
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
