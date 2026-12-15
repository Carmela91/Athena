import os
from pathlib import Path

os.environ.setdefault("ATHENA_OFFLINE_LLM", "1")
os.environ.setdefault("ATHENA_SKIP_MITRE", "1")

from athena.knowledge.case_memory import (
    CaseMemory,
    build_case_fingerprint,
    compare_fingerprints,
)
from athena.knowledge.graph import KnowledgeGraph
from athena.models.contracts import AnalysisRequest, Intent
from athena.orchestrator.orchestrator import Orchestrator

ROOT = Path(__file__).resolve().parents[1]


def _tmp_kg(tmp_path: Path) -> KnowledgeGraph:
    return KnowledgeGraph(db_path=tmp_path / "mem_test.sqlite3")


def test_fingerprint_stable_and_has_core_fields(tmp_path):
    orch = Orchestrator(db_path=str(tmp_path / "kg1.sqlite3"))
    res = orch.run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=str(ROOT / "test_advanced.json"),
            options={"enable_llm": False, "persist_memory": False},
        )
    )
    assert res.status == "ok"
    fp1 = build_case_fingerprint(res)
    fp2 = build_case_fingerprint(res)
    assert fp1["fingerprint_hash"] == fp2["fingerprint_hash"]
    assert isinstance(fp1.get("mitre_ids"), list)
    assert "schema" in fp1


def test_compare_identical_is_high():
    a = {
        "mitre_ids": ["T1059.001", "T1053.005"],
        "ioc_hashes": ["a" * 64],
        "ioc_network": ["domain:evil.test"],
        "sequence_types": ["lolbin-chain"],
        "behavior_types": ["persistence-runkey"],
        "attack_phases": ["execution", "persistence"],
        "detectors": [],
        "leading_kind": "malicious_chain",
        "fingerprint_hash": "abc",
    }
    b = dict(a)
    cmp = compare_fingerprints(a, b)
    assert cmp["similarity"] >= 0.99
    assert cmp["identical_fingerprint"] is True
    assert cmp["exact_hash_match"] is True


def test_compare_hash_overlap_boosts():
    a = {
        "mitre_ids": ["T1059.001"],
        "ioc_hashes": ["deadbeef" * 8],
        "ioc_network": [],
        "sequence_types": [],
        "behavior_types": [],
        "attack_phases": ["execution"],
        "leading_kind": "malware_execution",
        "fingerprint_hash": "x1",
    }
    b = {
        "mitre_ids": ["T1003.001"],
        "ioc_hashes": ["deadbeef" * 8],
        "ioc_network": [],
        "sequence_types": [],
        "behavior_types": [],
        "attack_phases": ["credential-access"],
        "leading_kind": "credential_access",
        "fingerprint_hash": "x2",
    }
    cmp = compare_fingerprints(a, b)
    assert cmp["exact_hash_match"] is True
    assert cmp["similarity"] >= 0.3
    assert any("hash" in r.lower() for r in cmp["reasons"])


def test_case_memory_remember_and_similar(tmp_path):
    kg = _tmp_kg(tmp_path)
    mem = CaseMemory(kg)
    orch = Orchestrator(db_path=str(tmp_path / "orch.sqlite3"))
    res = orch.run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=str(ROOT / "test_advanced.json"),
            options={"enable_llm": False, "enable_memory": False},
        )
    )
    assert res.status == "ok"
    stored = mem.remember(res, label="fixture-advanced")
    assert stored["persisted"] is True
    assert mem.list_cases()

    # Second remember of same pattern should match first
    report = mem.remember_and_match(res, persist=True, top_k=3, min_score=0.1)
    sims = report["similar_cases"]
    assert sims, "expected at least one similar case after first store"
    assert sims[0]["similarity"] >= 0.5
    assert report["memory_size"] >= 2


def test_orchestrator_attaches_memory_fields(tmp_path):
    db = tmp_path / "orch_mem.sqlite3"
    orch = Orchestrator(db_path=str(db))
    # seed memory with first run
    r1 = orch.run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=str(ROOT / "test_advanced.json"),
            options={"enable_llm": False, "persist_memory": True},
        )
    )
    assert r1.diagnosis
    assert r1.diagnosis.get("case_fingerprint")
    assert r1.diagnosis.get("stored_case")

    # second run should find similarity
    r2 = orch.run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=str(ROOT / "test_advanced.json"),
            options={"enable_llm": False, "persist_memory": True},
        )
    )
    sims = (r2.diagnosis or {}).get("similar_cases") or []
    assert sims, "second analysis should hit local CTI memory"
    assert sims[0].get("similarity_pct", 0) >= 50
