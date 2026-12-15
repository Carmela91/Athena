"""Interactive counterfactual / what-if engine.

Analyst drops claims or events -> Athena recomputes ALL hypothesis confidences
with the same deterministic scorer. Surfaces leader flips and pivot evidence.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from athena.hypotheses.schema import ClaimPolarity, Hypothesis
from athena.hypotheses.scorer import rank_hypotheses, score_hypothesis


def _as_hypotheses(hyps: list[Hypothesis] | list[dict[str, Any]]) -> list[Hypothesis]:
    out: list[Hypothesis] = []
    for h in hyps:
        if isinstance(h, Hypothesis):
            out.append(deepcopy(h))
        else:
            out.append(Hypothesis.model_validate(h))
    return out


def _claim_touches_events(claim_event_indices: list[int], drop_events: set[int]) -> str:
    evs = set(claim_event_indices or [])
    if not drop_events or not evs:
        return "none"
    if evs.issubset(drop_events):
        return "full"
    if evs & drop_events:
        return "partial"
    return "none"


def apply_drops_to_hypothesis(
    hyp: Hypothesis,
    drop_claim_ids: set[str] | None = None,
    drop_event_indices: set[int] | None = None,
) -> Hypothesis:
    drop_claims = drop_claim_ids or set()
    drop_events = drop_event_indices or set()
    trial = deepcopy(hyp)
    kept = []
    for c in trial.claims:
        if c.claim_id in drop_claims:
            continue
        touch = _claim_touches_events(list(c.event_indices or []), drop_events)
        if touch == "full":
            continue
        if touch == "partial":
            c = deepcopy(c)
            c.weight = float(c.weight) * 0.35
            meta = dict(c.metadata or {})
            meta["whatif_partial_drop"] = True
            c.metadata = meta
        kept.append(c)
    trial.claims = kept
    trial.counterfactual = {}
    trial.contribution_breakdown = {}
    return score_hypothesis(trial)

def what_if(
    hypotheses: list[Hypothesis] | list[dict[str, Any]],
    drop_claim_ids: list[str] | None = None,
    drop_event_indices: list[int] | None = None,
) -> dict[str, Any]:
    """Re-rank all hypotheses after dropping selected claims and/or events."""
    original = _as_hypotheses(hypotheses)
    original = rank_hypotheses(original)
    drop_c = set(drop_claim_ids or [])
    drop_e = set(int(i) for i in (drop_event_indices or []))

    before_leader = original[0] if original else None
    before_rows = [
        {
            "hypothesis_id": h.hypothesis_id,
            "title": h.title,
            "kind": h.kind.value if hasattr(h.kind, "value") else str(h.kind),
            "rank": h.rank,
            "confidence": h.confidence,
            "support_score": h.support_score,
            "contradict_score": h.contradict_score,
        }
        for h in original
    ]

    after = [
        apply_drops_to_hypothesis(h, drop_claim_ids=drop_c, drop_event_indices=drop_e)
        for h in original
    ]
    after = rank_hypotheses(after)
    after_leader = after[0] if after else None

    after_rows = []
    before_by_id = {h.hypothesis_id: h for h in original}
    for h in after:
        b = before_by_id.get(h.hypothesis_id)
        after_rows.append(
            {
                "hypothesis_id": h.hypothesis_id,
                "title": h.title,
                "kind": h.kind.value if hasattr(h.kind, "value") else str(h.kind),
                "rank": h.rank,
                "confidence": h.confidence,
                "support_score": h.support_score,
                "contradict_score": h.contradict_score,
                "confidence_delta": round(h.confidence - (b.confidence if b else 0), 4),
                "rank_delta": (b.rank - h.rank) if b else 0,
            }
        )

    leader_flipped = bool(
        before_leader
        and after_leader
        and before_leader.hypothesis_id != after_leader.hypothesis_id
    )

    if not drop_c and not drop_e:
        interpretation = "Nessuna evidenza rimossa — confidenze invariate."
    elif leader_flipped:
        interpretation = (
            f"LEADER FLIP: «{before_leader.title}» → «{after_leader.title}». "
            "Le evidenze rimosse erano pivotali per la conclusione guida."
        )
    elif before_leader and after_leader:
        after_row = next(
            (r for r in after_rows if r["hypothesis_id"] == before_leader.hypothesis_id),
            None,
        )
        delta = after_row["confidence_delta"] if after_row else 0.0
        if after_leader.hypothesis_id == before_leader.hypothesis_id and delta <= -0.15:
            interpretation = (
                f"L'ipotesi guida resta «{before_leader.title}» ma la confidence cade "
                f"di {abs(delta):.3f}. Le evidenze rimosse sono driver importanti."
            )
        elif after_leader.hypothesis_id == before_leader.hypothesis_id and abs(delta) < 0.05:
            interpretation = (
                f"La conclusione è resiliente: rimuovere queste evidenze non sposta "
                f"in modo materiale «{before_leader.title}»."
            )
        else:
            interpretation = (
                f"Dopo il what-if la guida è «{after_leader.title}» "
                f"(conf={after_leader.confidence:.3f})."
            )
    else:
        interpretation = "What-if completato."

    return {
        "drop_claim_ids": sorted(drop_c),
        "drop_event_indices": sorted(drop_e),
        "before": before_rows,
        "after": after_rows,
        "before_leading_id": before_leader.hypothesis_id if before_leader else None,
        "after_leading_id": after_leader.hypothesis_id if after_leader else None,
        "before_leading_title": before_leader.title if before_leader else None,
        "after_leading_title": after_leader.title if after_leader else None,
        "before_leading_confidence": before_leader.confidence if before_leader else None,
        "after_leading_confidence": after_leader.confidence if after_leader else None,
        "leader_flipped": leader_flipped,
        "interpretation": interpretation,
        "method": (
            "Deterministic re-score via support/contradict weights. "
            "LLM does not participate in what-if ranking."
        ),
    }

def find_pivot_claims(
    hypotheses: list[Hypothesis] | list[dict[str, Any]],
    max_claims: int = 8,
    flip_only: bool = False,
) -> list[dict[str, Any]]:
    """Probe support claims of the leader; flag flips or conf drops >= 0.10."""
    original = rank_hypotheses(_as_hypotheses(hypotheses))
    if not original:
        return []
    leader = original[0]
    pivots: list[dict[str, Any]] = []

    support_claims = [
        c
        for c in leader.claims
        if (
            c.polarity == ClaimPolarity.SUPPORT
            or getattr(c.polarity, "value", c.polarity) == "support"
        )
    ]
    support_claims = sorted(support_claims, key=lambda c: float(c.weight), reverse=True)

    for claim in support_claims[:20]:
        report = what_if(original, drop_claim_ids=[claim.claim_id])
        after_row = next(
            (r for r in report["after"] if r["hypothesis_id"] == leader.hypothesis_id),
            None,
        )
        delta = after_row["confidence_delta"] if after_row else None
        flipped = bool(report.get("leader_flipped"))
        significant = flipped or (delta is not None and delta <= -0.10)
        if flip_only and not flipped:
            continue
        if not significant:
            continue
        pivots.append(
            {
                "claim_id": claim.claim_id,
                "statement": claim.statement,
                "weight": float(claim.weight),
                "event_indices": list(claim.event_indices or []),
                "evidence_refs": list(claim.evidence_refs or []),
                "mitre_ids": list(claim.mitre_ids or []),
                "leader_flipped": flipped,
                "confidence_delta_on_leader": delta,
                "after_leading_title": report.get("after_leading_title"),
                "interpretation": report.get("interpretation"),
            }
        )
        if len(pivots) >= max_claims:
            break

    pivots.sort(
        key=lambda p: (
            not p.get("leader_flipped"),
            p.get("confidence_delta_on_leader")
            if p.get("confidence_delta_on_leader") is not None
            else 0,
        )
    )
    return pivots


def what_if_from_diagnosis_dict(
    diagnosis: dict[str, Any],
    drop_claim_ids: list[str] | None = None,
    drop_event_indices: list[int] | None = None,
) -> dict[str, Any]:
    """UI helper: run what-if on a serialized DiagnosisReport."""
    hyps = diagnosis.get("hypotheses") or []
    return what_if(hyps, drop_claim_ids=drop_claim_ids, drop_event_indices=drop_event_indices)
