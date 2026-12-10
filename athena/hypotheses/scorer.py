
"""Deterministic scoring for support/contradict claims."""

from __future__ import annotations

from athena.hypotheses.schema import Claim, ClaimPolarity, Hypothesis


def score_hypothesis(hyp: Hypothesis) -> Hypothesis:
    support = 0.0
    contradict = 0.0
    for c in hyp.claims:
        w = max(0.05, float(c.weight))
        if c.polarity == ClaimPolarity.SUPPORT:
            support += w
        else:
            contradict += w

    hyp.support_score = round(support, 3)
    hyp.contradict_score = round(contradict, 3)

    # Logistic-ish squash of net evidence into 0..1
    net = support - 1.15 * contradict
    # map net from ~[-8, 12] to confidence
    if net <= -4:
        conf = 0.05
    elif net >= 10:
        conf = 0.95
    else:
        conf = 1 / (1 + pow(2.718281828, -(net - 1.5) / 2.2))
        conf = max(0.05, min(0.95, conf))

    # Penalize if no support at all
    if support <= 0 and contradict > 0:
        conf = min(conf, 0.2)
    if support <= 0 and contradict <= 0:
        conf = 0.15

    hyp.confidence = round(conf, 3)
    return hyp


def rank_hypotheses(hyps: list[Hypothesis]) -> list[Hypothesis]:
    scored = [score_hypothesis(h) for h in hyps]
    scored.sort(key=lambda h: (h.confidence, h.support_score - h.contradict_score), reverse=True)
    for i, h in enumerate(scored, start=1):
        h.rank = i
    return scored
