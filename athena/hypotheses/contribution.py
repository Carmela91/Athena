"""Confidence contribution explainability — leave-one-out claim drivers.

Shows *why* a hypothesis has confidence C as signed contributions:
  +2.4  Sequenza LOLBin
  +1.8  Encoded PowerShell
  -1.0  Allowlist baseline
and the delta if that single claim is removed.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from athena.hypotheses.schema import (
    Claim,
    ClaimPolarity,
    EvidenceContribution,
    Hypothesis,
    HypothesisBreakdown,
)
from athena.hypotheses.scorer import score_hypothesis


def _as_hypothesis(h: Hypothesis | dict[str, Any]) -> Hypothesis:
    if isinstance(h, Hypothesis):
        return h
    return Hypothesis.model_validate(h)


def _polarity_value(c: Claim) -> str:
    p = c.polarity
    return p.value if hasattr(p, "value") else str(p)


def claim_contributions(hyp: Hypothesis | dict[str, Any]) -> list[EvidenceContribution]:
    """Leave-one-out contribution of each claim to hypothesis confidence."""
    base = _as_hypothesis(hyp)
    scored = score_hypothesis(deepcopy(base))
    base_conf = float(scored.confidence)
    out: list[EvidenceContribution] = []

    for claim in scored.claims:
        trial = deepcopy(scored)
        trial.claims = [c for c in trial.claims if c.claim_id != claim.claim_id]
        trial = score_hypothesis(trial)
        delta = round(float(trial.confidence) - base_conf, 4)
        pol = _polarity_value(claim)
        signed = float(claim.weight) if pol == "support" else -1.15 * float(claim.weight)
        out.append(
            EvidenceContribution(
                claim_id=claim.claim_id,
                polarity=pol,
                weight=float(claim.weight),
                statement=claim.statement,
                signed_contribution=round(signed, 3),
                delta_if_removed=delta,
                event_indices=list(claim.event_indices or []),
                evidence_refs=list(claim.evidence_refs or []),
                mitre_ids=list(claim.mitre_ids or []),
                source=claim.source or "engine",
            )
        )

    # Most damaging removal first (largest drop in confidence)
    out.sort(key=lambda x: (x.delta_if_removed, -abs(x.signed_contribution)))
    return out


def build_breakdown(hyp: Hypothesis | dict[str, Any]) -> HypothesisBreakdown:
    h = score_hypothesis(deepcopy(_as_hypothesis(hyp)))
    contribs = claim_contributions(h)
    top = None
    if contribs:
        # claim whose removal hurts confidence the most
        top = min(contribs, key=lambda c: c.delta_if_removed)
    return HypothesisBreakdown(
        hypothesis_id=h.hypothesis_id,
        title=h.title,
        kind=h.kind.value if hasattr(h.kind, "value") else str(h.kind),
        confidence=float(h.confidence),
        support_score=float(h.support_score),
        contradict_score=float(h.contradict_score),
        contributions=contribs,
        top_driver_claim_id=top.claim_id if top else None,
        top_driver_statement=top.statement if top else None,
        top_driver_delta=top.delta_if_removed if top else None,
    )


def build_all_breakdowns(hypotheses: list[Hypothesis] | list[dict]) -> list[HypothesisBreakdown]:
    return [build_breakdown(h) for h in hypotheses]


def attach_contributions(hypotheses: list[Hypothesis]) -> list[Hypothesis]:
    """Mutate hypotheses with contribution metadata for serialization."""
    for h in hypotheses:
        bd = build_breakdown(h)
        h.contribution_breakdown = bd.model_dump(mode="json")
    return hypotheses


def format_contribution_lines(breakdown: HypothesisBreakdown | dict, limit: int = 12) -> list[str]:
    """Human-readable +/− lines for UI/report."""
    if isinstance(breakdown, dict):
        contribs = breakdown.get("contributions") or []
        conf = breakdown.get("confidence")
    else:
        contribs = [c.model_dump(mode="json") for c in breakdown.contributions]
        conf = breakdown.confidence
    lines: list[str] = []
    if conf is not None:
        lines.append(f"confidence={float(conf):.3f}")
    for c in contribs[:limit]:
        pol = c.get("polarity")
        w = float(c.get("weight") or 0)
        sign = "+" if pol == "support" else "−"
        delta = c.get("delta_if_removed")
        delta_s = f"  (if removed → Δ {delta:+.3f})" if delta is not None else ""
        lines.append(f"{sign}{w:.2f}  {c.get('statement')}{delta_s}")
    return lines
