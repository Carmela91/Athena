"""Differential Diagnosis Engine — orchestrates hypotheses."""

from __future__ import annotations

from athena.hypotheses.counterfactual import apply_counterfactuals
from athena.hypotheses.generator import generate_hypotheses
from athena.hypotheses.schema import DiagnosisReport, Hypothesis, MissingEvidence
from athena.hypotheses.scorer import rank_hypotheses
from athena.models.contracts import AnalysisResult


class DifferentialDiagnosisEngine:
    version = "1.0"

    def diagnose(self, result: AnalysisResult) -> DiagnosisReport:
        hyps = generate_hypotheses(result)
        hyps = rank_hypotheses(hyps)
        hyps = apply_counterfactuals(result, hyps)

        # global missing evidence = union of top hypotheses
        missing: list[MissingEvidence] = []
        seen = set()
        for h in hyps[:4]:
            for m in h.missing_evidence:
                key = m.description
                if key in seen:
                    continue
                seen.add(key)
                if h.hypothesis_id not in m.related_hypothesis_ids:
                    m.related_hypothesis_ids.append(h.hypothesis_id)
                missing.append(m)

        leading = hyps[0] if hyps else None
        priorities = self._priorities(hyps, missing)

        return DiagnosisReport(
            case_ref=result.source_file or result.request_id,
            leading_hypothesis_id=leading.hypothesis_id if leading else None,
            hypotheses=hyps,
            missing_evidence=missing[:12],
            investigator_priorities=priorities,
        )

    @staticmethod
    def _priorities(hyps: list[Hypothesis], missing: list[MissingEvidence]) -> list[str]:
        out: list[str] = []
        if not hyps:
            return ["Raccogliere più telemetria prima di concludere"]
        lead = hyps[0]
        out.append(
            f"Valutare ipotesi guida [{lead.rank}] {lead.title} (conf={lead.confidence:.2f})"
        )
        cf = lead.counterfactual or {}
        if cf.get("dropped_event_indices") is not None:
            out.append(
                f"Counterfactual: drop eventi {cf.get('dropped_event_indices')} → "
                f"conf {cf.get('original_confidence')}→{cf.get('counterfactual_confidence')} "
                f"(resiliente={cf.get('chain_resilient')})"
            )
        # runner-up if close
        if len(hyps) > 1 and (hyps[0].confidence - hyps[1].confidence) < 0.12:
            out.append(
                f"Ipotesi alternative vicine: {hyps[1].title} (conf={hyps[1].confidence:.2f}) — non scartare"
            )
        for m in missing:
            if m.priority == "high":
                out.append(f"Missing HIGH: {m.suggested_action or m.description}")
        # always add top contradict of leading
        contr = [c for c in lead.claims if c.polarity.value == "contradict"]
        if contr:
            contr.sort(key=lambda c: c.weight, reverse=True)
            out.append(f"Confutazione principale da risolvere: {contr[0].statement}")
        return out[:10]
