
import json
import os
from pathlib import Path

os.environ.setdefault("ATHENA_OFFLINE_LLM", "1")
os.environ.setdefault("ATHENA_SKIP_MITRE", "1")

from athena.iocs.manager import import_iocs_to_kg, list_iocs, export_iocs_json, parse_iocs_document
from athena.export.stix_export import build_stix_bundle, export_stix_bundle
from athena.knowledge.graph import KnowledgeGraph
from athena.models.contracts import AnalysisRequest, Intent, AnalysisResult, RiskAssessment, RiskLevel, Finding, FindingKind, MitreMapping
from athena.orchestrator.orchestrator import Orchestrator
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def test_parse_and_import_iocs(tmp_path):
    doc = {
        "source": "unit",
        "iocs": [
            {"type": "sha256", "value": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", "confidence": 0.9, "mitre": ["T1204"], "tags": ["u"]},
            {"type": "ip", "value": "203.0.113.10", "confidence": 0.7},
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        ],
    }
    p = tmp_path / "iocs.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    items = parse_iocs_document(p)
    assert len(items) >= 3
    db = tmp_path / "kg.sqlite3"
    kg = KnowledgeGraph(db_path=db)
    stats = import_iocs_to_kg(kg, p)
    assert stats["added"] >= 3
    rows = list_iocs(kg)
    assert any(r["type"] == "sha256" for r in rows)
    assert any(r["type"] == "ip" for r in rows)
    out = tmp_path / "out.json"
    info = export_iocs_json(kg, out)
    assert info["count"] >= 3
    assert out.exists()
    kg.close()


def test_stix_bundle_from_analysis_result():
    result = AnalysisResult(
        status="ok",
        summary="test case",
        source_file="case.json",
        events_parsed=2,
        mitre_mappings=[MitreMapping(technique_id="T1059.001", name="PowerShell", confidence=0.8)],
        findings=[Finding(kind=FindingKind.HASH_IOC, title="Hash match", confidence=0.9, mitre_ids=["T1204"])],
        iocs=[{"type": "sha256", "value": "a" * 64, "confidence": 0.95, "tags": ["x"]}],
        special_hits=[{
            "detector": "hash_ioc",
            "rule_id": "hash-match-sha256",
            "matched_token": "a" * 64,
            "confidence": 0.95,
            "metadata": {"hash_type": "sha256", "hash_value": "a" * 64},
        }],
        evidence=[],
        risk=RiskAssessment(score=80, level=RiskLevel.ALTO),
    )
    bundle = build_stix_bundle(result, name="unit-case")
    assert bundle["type"] == "bundle"
    types = {o["type"] for o in bundle["objects"]}
    assert "indicator" in types
    assert "attack-pattern" in types
    assert "report" in types
    # pattern present
    inds = [o for o in bundle["objects"] if o["type"] == "indicator"]
    assert any("SHA-256" in o.get("pattern", "") for o in inds)


def test_export_stix_file(tmp_path):
    result = AnalysisResult(
        summary="x",
        iocs=[{"type": "md5", "value": "c" * 32, "confidence": 0.8}],
        risk=RiskAssessment(score=10, level=RiskLevel.BASSO),
    )
    out = tmp_path / "c.stix.json"
    info = export_stix_bundle(result, out)
    assert out.exists()
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["type"] == "bundle"
    assert info["objects"] >= 2


def test_orchestrator_analyze_to_stix(tmp_path):
    case = [{
        "EventID": 1,
        "Image": r"C:\Windows\System32\notepad.exe",
        "CommandLine": "notepad.exe",
        "Hashes": "SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "ProcessGuid": "{1}",
    }]
    log = tmp_path / "log.json"
    log.write_text(json.dumps(case), encoding="utf-8")
    orch = Orchestrator()
    res = orch.run(AnalysisRequest(intent=Intent.ANALYZE_LOGS, raw_input=str(log), options={"enable_llm": False}))
    assert res.status == "ok"
    out = tmp_path / "out.stix.json"
    info = export_stix_bundle(res, out, name="hash-case")
    assert out.exists() and info["objects"] > 0
    bundle = json.loads(out.read_text(encoding="utf-8"))
    assert any(o["type"] == "report" for o in bundle["objects"])
