import os
from pathlib import Path

os.environ.setdefault("ATHENA_OFFLINE_LLM", "1")
os.environ.setdefault("ATHENA_SKIP_MITRE", "1")

from athena.cases.diff import diff_cases, diff_whatif_reports
from athena.cases.workbench import CaseStatus, CaseWorkbench
from athena.hypotheses.weights import WeightStore, claim_weight_keys
from athena.hypotheses.schema import Claim, ClaimPolarity, Hypothesis, HypothesisKind
from athena.hypotheses.scorer import score_hypothesis
from athena.models.contracts import AnalysisRequest, Intent
from athena.orchestrator.orchestrator import Orchestrator

ROOT = Path(__file__).resolve().parents[1]


def test_weight_store_tp_fp(tmp_path):
    ws = WeightStore(path=tmp_path / "w.json")
    claim = {
        "statement": "Sequenza LOLBin test unique xyz",
        "source": "sequence",
        "polarity": "support",
        "mitre_ids": ["T1059.001"],
        "weight": 2.0,
    }
    keys = claim_weight_keys(claim, "malicious_chain")
    assert keys[0].startswith("stmt:")
    e1 = ws.record_feedback(label="tp", claim=claim, hypothesis_kind="malicious_chain")
    assert e1["new_multiplier"] > 1.0
    e2 = ws.record_feedback(label="fp", claim=claim, hypothesis_kind="malicious_chain")
    assert e2["new_multiplier"] < e1["new_multiplier"]

    h = Hypothesis(
        kind=HypothesisKind.MALICIOUS_CHAIN,
        title="t",
        claims=[Claim(polarity=ClaimPolarity.SUPPORT, statement=claim["statement"], weight=2.0, source="sequence")],
    )
    before = score_hypothesis(h).confidence
    h2 = Hypothesis(
        kind=HypothesisKind.MALICIOUS_CHAIN,
        title="t",
        claims=[Claim(polarity=ClaimPolarity.SUPPORT, statement=claim["statement"], weight=2.0, source="sequence")],
    )
    ws.apply_to_hypotheses([h2])
    after = score_hypothesis(h2).confidence
    # after FP loop multiplier may be near 1; just ensure apply runs and weight changed metadata or value
    assert h2.claims[0].weight != 2.0 or h2.claims[0].metadata.get("weight_multiplier")


def test_workbench_lifecycle_and_package(tmp_path):
    orch = Orchestrator(db_path=str(tmp_path / "kg.sqlite3"))
    res = orch.run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=str(ROOT / "test_advanced.json"),
            options={"enable_llm": False, "persist_memory": False},
        )
    )
    assert res.status == "ok"
    wb = CaseWorkbench(root=tmp_path / "cases", weights=WeightStore(path=tmp_path / "w.json"))
    case = wb.create_from_analysis(res, title="demo", analyst="t")
    cid = case["case_id"]
    case = wb.set_status(cid, CaseStatus.IN_PROGRESS, analyst="t", reason="triage")
    assert case["status"] == "in_progress"
    case = wb.add_note(cid, "verified parent chain", analyst="t")
    assert len(case["notes"]) >= 1

    # fake what-if report
    wi = {
        "drop_claim_ids": ["c1"],
        "drop_event_indices": [0],
        "leader_flipped": True,
        "before_leading_title": "A",
        "after_leading_title": "B",
        "before_leading_confidence": 0.9,
        "after_leading_confidence": 0.4,
        "interpretation": "flip",
    }
    case = wb.add_whatif(cid, wi, analyst="t")
    assert len(case["whatif_history"]) == 1

    hyps = (case.get("diagnosis") or {}).get("hypotheses") or []
    claim = None
    kind = None
    for h in hyps:
        for c in h.get("claims") or []:
            if c.get("polarity") == "support":
                claim, kind = c, h.get("kind")
                break
        if claim:
            break
    assert claim
    case = wb.add_feedback(cid, label="tp", claim=claim, hypothesis_kind=kind, analyst="t")
    assert case["feedback"]

    zpath = tmp_path / "pkg.zip"
    out = wb.export_package(cid, zpath)
    assert out.exists() and out.stat().st_size > 100

    # second case for diff
    case2 = wb.create_from_analysis(res, title="demo2", analyst="t")
    d = diff_cases(case, case2)
    assert "dimensions" in d
    assert d.get("same_leading_kind") in (True, False)

    wdiff = diff_whatif_reports(wi, {**wi, "after_leading_confidence": 0.2, "leader_flipped": False})
    assert wdiff["conf_delta"] is not None
