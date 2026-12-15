
"""Differential Diagnosis Engine ? orchestrates hypotheses + DDX layer."""

from __future__ import annotations

from athena.hypotheses.contribution import attach_contributions, build_all_breakdowns
from athena.hypotheses.counterfactual import apply_counterfactuals
from athena.hypotheses.generator import generate_hypotheses
from athena.hypotheses.graph_model import build_diagnosis_graph, graph_to_ascii, graph_to_mermaid
from athena.hypotheses.hunting import build_hunt_suggestions, next_likely_steps
from athena.hypotheses.narrator import build_narrative, build_storyboard
from athena.hypotheses.schema import DiagnosisReport, Hypothesis, MissingEvidence
from athena.hypotheses.scorer import rank_hypotheses
from athena.hypotheses.whatif import find_pivot_claims
from athena.models.contracts import AnalysisResult


class DifferentialDiagnosisEngine:
    version = "2.0"

    def diagnose(self, result: AnalysisResult) -> DiagnosisReport:
        hyps = generate_hypotheses(result)
        # Local TP/FP learning multipliers (explainable, versioned JSON)
        try:
            from athena.hypotheses.weights import WeightStore

            hyps = WeightStore().apply_to_hypotheses(hyps)
        except Exception:
            pass
        hyps = rank_hypotheses(hyps)
        hyps = apply_counterfactuals(result, hyps)
        hyps = attach_contributions(hyps)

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
        leading_id = leading.hypothesis_id if leading else None

        breakdowns = build_all_breakdowns(hyps)
        graph = build_diagnosis_graph(hyps, missing=missing, leading_id=leading_id)
        pivots = find_pivot_claims(hyps, max_claims=6)
        storyboard = build_storyboard(result)
        narrative = build_narrative(result, storyboard)
        hunts = build_hunt_suggestions(result, hyps, missing)
        next_steps = next_likely_steps(
            result,
            hyps,
            storyboard_phases=[s.phase for s in storyboard],
        )
        priorities = self._priorities(hyps, missing, pivots, hunts, next_steps)

        return DiagnosisReport(
            case_ref=result.source_file or result.request_id,
            leading_hypothesis_id=leading_id,
            hypotheses=hyps,
            missing_evidence=missing[:12],
            investigator_priorities=priorities,
            contribution_breakdowns=[b.model_dump(mode="json") for b in breakdowns],
            diagnosis_graph=graph.model_dump(mode="json"),
            diagnosis_graph_mermaid=graph_to_mermaid(graph),
            diagnosis_graph_ascii=graph_to_ascii(graph),
            pivot_claims=pivots,
            storyboard=[s.model_dump(mode="json") for s in storyboard],
            narrative_segments=[n.model_dump(mode="json") for n in narrative],
            hunt_suggestions=[h.model_dump(mode="json") for h in hunts],
            next_likely_steps=next_steps,
            version=self.version,
            method_notes=(
                "Hypothesis confidences are deterministic (support/contradict weights). "
                "Contribution bars use leave-one-out. What-if reuses the same scorer. "
                "LLM does not create or rank hypotheses. Narrative is evidence-anchored."
            ),
        )

    @staticmethod
    def _priorities(
        hyps: list[Hypothesis],
        missing: list[MissingEvidence],
        pivots: list[dict],
        hunts: list,
        next_steps: list[dict],
    ) -> list[str]:
        out: list[str] = []
        if not hyps:
            return ["Raccogliere piu telemetria prima di concludere"]
        lead = hyps[0]
        out.append(
            f"Valutare ipotesi guida [{lead.rank}] {lead.title} (conf={lead.confidence:.2f})"
        )
        cf = lead.counterfactual or {}
        if cf.get("dropped_event_indices") is not None:
            out.append(
                f"Counterfactual auto: drop eventi {cf.get('dropped_event_indices')} -> "
                f"conf {cf.get('original_confidence')}->{cf.get('counterfactual_confidence')} "
                f"(resiliente={cf.get('chain_resilient')})"
            )
        if pivots:
            p0 = pivots[0]
            flip = " LEADER-FLIP" if p0.get("leader_flipped") else ""
            out.append(
                f"Evidenza pivot{flip}: {p0.get('statement')} "
                f"(delta={p0.get('confidence_delta_on_leader')})"
            )
        if len(hyps) > 1 and (hyps[0].confidence - hyps[1].confidence) < 0.12:
            out.append(
                f"Ipotesi alternative vicine: {hyps[1].title} (conf={hyps[1].confidence:.2f}) ? non scartare"
            )
        for m in missing:
            if m.priority == "high":
                out.append(f"Missing HIGH: {m.suggested_action or m.description}")
        contr = [c for c in lead.claims if c.polarity.value == "contradict"]
        if contr:
            contr.sort(key=lambda c: c.weight, reverse=True)
            out.append(f"Confutazione principale da risolvere: {contr[0].statement}")
        for h in hunts[:2]:
            title = h.title if hasattr(h, "title") else h.get("title")
            out.append(f"Hunt: {title}")
        for s in next_steps[:2]:
            out.append(
                f"Next likely: {s.get('expected_phase')} ({s.get('technique_id')}) ? {s.get('label')}"
            )
        return out[:12]
