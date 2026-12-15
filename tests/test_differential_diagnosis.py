
import os
from pathlib import Path

os.environ.setdefault("ATHENA_OFFLINE_LLM", "1")
os.environ.setdefault("ATHENA_SKIP_MITRE", "1")

from athena.hypotheses.engine import DifferentialDiagnosisEngine
from athena.hypotheses.scorer import rank_hypotheses, score_hypothesis
from athena.hypotheses.schema import Claim, ClaimPolarity, Hypothesis, HypothesisKind
from athena.models.contracts import AnalysisRequest, Intent
from athena.orchestrator.orchestrator import Orchestrator

ROOT = Path(__file__).resolve().parents[1]


def test_score_hypothesis_basic():
    h = Hypothesis(
        kind=HypothesisKind.MALICIOUS_CHAIN,
        title="t",
        claims=[
            Claim(polarity=ClaimPolarity.SUPPORT, statement="a", weight=3),
            Claim(polarity=ClaimPolarity.CONTRADICT, statement="b", weight=1),
        ],
    )
    h = score_hypothesis(h)
    assert 0 < h.confidence < 1
    assert h.support_score >= 3


def test_diagnose_on_advanced_fixture():
    orch = Orchestrator()
    res = orch.run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=str(ROOT / "test_advanced.json"),
            options={"enable_llm": False},
        )
    )
    assert res.status == "ok"
    assert res.diagnosis
    hyps = res.diagnosis.get("hypotheses") or []
    assert len(hyps) >= 3
    assert hyps[0].get("rank") == 1
    assert hyps[0].get("confidence") >= hyps[-1].get("confidence")
    assert hyps[0].get("claims")
    assert "counterfactual" in hyps[0]
    assert res.diagnosis.get("investigator_priorities")


def test_diagnose_engine_direct():
    orch = Orchestrator()
    res = orch.run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=str(ROOT / "test_sqli_malware.json"),
            options={"enable_llm": False},
        )
    )
    dx = DifferentialDiagnosisEngine().diagnose(res)
    assert dx.hypotheses
    kinds = {h.kind for h in dx.hypotheses}
    assert HypothesisKind.MALICIOUS_CHAIN in kinds or HypothesisKind.MALWARE_EXECUTION in kinds
    # web/sqli fixture should boost web exploit somehow
    assert dx.leading() is not None


def test_ddx_layer_on_advanced_fixture():
    orch = Orchestrator()
    res = orch.run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=str(ROOT / "test_advanced.json"),
            options={"enable_llm": False},
        )
    )
    dx = res.diagnosis or {}
    assert dx.get("version") in {"2.0", "1.0"} or dx.get("contribution_breakdowns") is not None
    assert dx.get("contribution_breakdowns"), "expected contribution breakdowns"
    assert dx.get("diagnosis_graph"), "expected diagnosis graph"
    g = dx["diagnosis_graph"]
    assert g.get("nodes") and g.get("edges")
    assert any(n.get("kind") == "hypothesis" for n in g["nodes"])
    assert dx.get("storyboard"), "expected storyboard"
    assert dx.get("narrative_segments"), "expected narrative"
    assert dx.get("hunt_suggestions") is not None
    assert dx.get("next_likely_steps") is not None
    # every narrative segment that claims anchored should have events or be overview/synthesis
    for seg in dx["narrative_segments"]:
        if seg.get("phase") not in {"overview", "synthesis", "unknown"} and seg.get("anchored"):
            assert isinstance(seg.get("event_indices"), list)


def test_what_if_recomputes_and_is_deterministic():
    from athena.hypotheses.whatif import what_if
    from copy import deepcopy

    orch = Orchestrator()
    res = orch.run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=str(ROOT / "test_advanced.json"),
            options={"enable_llm": False},
        )
    )
    hyps = (res.diagnosis or {}).get("hypotheses") or []
    assert hyps
    lead = hyps[0]
    support = [c for c in lead.get("claims") or [] if c.get("polarity") == "support"]
    assert support
    drop_id = support[0]["claim_id"]
    r1 = what_if(hyps, drop_claim_ids=[drop_id])
    r2 = what_if(deepcopy(hyps), drop_claim_ids=[drop_id])
    assert r1["after_leading_confidence"] == r2["after_leading_confidence"]
    assert "after" in r1 and len(r1["after"]) == len(hyps)
    # dropping a support claim should not increase the original leader confidence
    after_row = next(r for r in r1["after"] if r["hypothesis_id"] == lead["hypothesis_id"])
    assert after_row["confidence_delta"] <= 0.001


def test_contribution_leave_one_out_signs():
    from athena.hypotheses.contribution import build_breakdown

    h = Hypothesis(
        kind=HypothesisKind.MALICIOUS_CHAIN,
        title="t",
        claims=[
            Claim(polarity=ClaimPolarity.SUPPORT, statement="strong", weight=4),
            Claim(polarity=ClaimPolarity.SUPPORT, statement="weak", weight=0.5),
            Claim(polarity=ClaimPolarity.CONTRADICT, statement="noise", weight=1),
        ],
    )
    bd = build_breakdown(h)
    assert bd.contributions
    # removing the strong support should hurt more than removing weak
    by_stmt = {c.statement: c.delta_if_removed for c in bd.contributions}
    assert by_stmt["strong"] <= by_stmt["weak"]
