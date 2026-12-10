"""Counterfactual checks: does the leading chain still hold if key events are removed?"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from athena.hypotheses.schema import Hypothesis
from athena.models.contracts import AnalysisResult


def counterfactual_for_hypothesis(
    result: AnalysisResult,
    hyp: Hypothesis,
    drop_event_indices: list[int] | None = None,
) -> dict[str, Any]:
    """
    Lightweight counterfactual:
      - identify pivotal event indices from supporting claims/sequences
      - drop them and recompute a proxy confidence delta
    Does not re-run full correlation (fast, explainable).
    """
    support_events: list[int] = []
    for c in hyp.claims:
        if c.polarity.value == "support":
            support_events.extend(c.event_indices or [])
    # sequences
    for s in (result.multi_event or {}).get("sequences") or []:
        support_events.extend(list(s.get("event_indices") or []))

    support_events = sorted(set(i for i in support_events if isinstance(i, int)))
    if drop_event_indices is None:
        # drop top 1-2 most referenced events
        from collections import Counter
        cnt = Counter()
        for c in hyp.claims:
            if c.polarity.value == "support":
                for i in c.event_indices or []:
                    cnt[i] += int(max(1, c.weight))
        drop_event_indices = [e for e, _ in cnt.most_common(2)]
        if not drop_event_indices and support_events:
            drop_event_indices = support_events[:1]

    drop_set = set(drop_event_indices or [])

    # Recompute proxy support after dropping claims tied only to dropped events
    kept_support = 0.0
    lost_support = 0.0
    for c in hyp.claims:
        if c.polarity.value != "support":
            continue
        evs = set(c.event_indices or [])
        if evs and evs.issubset(drop_set):
            lost_support += float(c.weight)
        elif evs and (evs & drop_set) and not (evs - drop_set):
            lost_support += float(c.weight) * 0.8
        elif evs & drop_set:
            lost_support += float(c.weight) * 0.35
            kept_support += float(c.weight) * 0.65
        else:
            kept_support += float(c.weight)

    contradict = hyp.contradict_score
    # base net vs new net
    old_net = hyp.support_score - 1.15 * contradict
    new_net = kept_support - 1.15 * contradict
    old_conf = hyp.confidence

    def _squash(net: float) -> float:
        if net <= -4:
            return 0.05
        if net >= 10:
            return 0.95
        conf = 1 / (1 + pow(2.718281828, -(net - 1.5) / 2.2))
        return max(0.05, min(0.95, conf))

    new_conf = _squash(new_net)
    delta = round(new_conf - old_conf, 3)
    resilient = new_conf >= max(0.45, old_conf - 0.15) and kept_support >= 1.5

    return {
        "dropped_event_indices": sorted(drop_set),
        "original_confidence": old_conf,
        "counterfactual_confidence": round(new_conf, 3),
        "confidence_delta": delta,
        "kept_support": round(kept_support, 3),
        "lost_support": round(lost_support, 3),
        "chain_resilient": resilient,
        "interpretation": (
            "La catena resta plausibile anche senza gli eventi rimossi."
            if resilient
            else "La catena dipende in modo critico dagli eventi rimossi — verificare quei nodi per primi."
        ),
    }


def apply_counterfactuals(result: AnalysisResult, hypotheses: list[Hypothesis]) -> list[Hypothesis]:
    for h in hypotheses:
        if h.kind.value in {"benign_admin", "noise_false_positive", "insufficient_data"}:
            # still useful but lighter
            h.counterfactual = counterfactual_for_hypothesis(result, h)
        else:
            h.counterfactual = counterfactual_for_hypothesis(result, h)
    return hypotheses
