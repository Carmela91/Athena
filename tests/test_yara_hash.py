import os
import json
import tempfile
from pathlib import Path

os.environ.setdefault("ATHENA_OFFLINE_LLM", "1")
os.environ.setdefault("ATHENA_SKIP_MITRE", "1")

from athena.engines.soc.detectors.hash_ioc import HashIocMatcher, load_hash_iocs_file
from athena.engines.soc.detectors.yara_scan import YaraDetector
from athena.engines.soc.correlation import CorrelationEngine
from athena.engines.soc.sysmon_parser import SysmonParser
from athena.knowledge.graph import KnowledgeGraph
from athena.models.contracts import AnalysisRequest, Intent, FindingKind
from athena.orchestrator.orchestrator import Orchestrator

ROOT = Path(__file__).resolve().parents[1]
SEED = ROOT / "athena" / "data" / "iocs" / "local_hash_iocs.json"


def test_yara_detector_graceful_without_or_with_yara():
    det = YaraDetector()
    info = det.info()
    assert "status" in info
    assert "yara_installed" in info
    events = [{"_index": 0, "command_line": "UNION SELECT password FROM users", "image": "a.exe"}]
    hits = det.scan_events(events)
    assert isinstance(hits, list)


def test_hash_ioc_match_from_telemetry():
    db = Path(tempfile.gettempdir()) / "athena_hash_test.sqlite3"
    if db.exists():
        db.unlink()
    kg = KnowledgeGraph(db_path=db)
    n = load_hash_iocs_file(SEED, kg)
    assert n >= 3
    events = [
        {
            "_index": 0,
            "image": r"C:\temp\evil.exe",
            "command_line": "run evil",
            "hashes": "SHA256=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA,MD5=CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
        }
    ]
    hits = HashIocMatcher(kg, enable_file_hash=False).scan_events(events)
    assert hits, "expected hash IOC matches against seeded KG"
    assert all(h["detector"] == "hash_ioc" for h in hits)
    assert all(h.get("matched_token") for h in hits)
    kg.close()


def test_correlation_emits_hash_special_hits():
    db = Path(tempfile.gettempdir()) / "athena_hash_corr.sqlite3"
    if db.exists():
        db.unlink()
    kg = KnowledgeGraph(db_path=db)
    load_hash_iocs_file(SEED, kg)
    events = [
        {
            "EventID": 1,
            "Image": r"C:\Windows\System32\cmd.exe",
            "CommandLine": "cmd /c echo test",
            "Hashes": "SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "ProcessGuid": "{1}",
        }
    ]
    norm = [SysmonParser()._normalize(e) for e in events]
    result = CorrelationEngine(kg).analyze(norm)
    special = result.get("special_hits") or []
    assert any(h.get("detector") == "hash_ioc" for h in special)
    kg.close()


def test_orchestrator_hash_finding_kind():
    case = [{
        "EventID": 1,
        "Image": r"C:\Windows\System32\notepad.exe",
        "CommandLine": "notepad.exe",
        "Hashes": "SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "ProcessGuid": "{h1}",
    }]
    path = ROOT / "test_hash_ioc_case.json"
    path.write_text(json.dumps(case, indent=2), encoding="utf-8")
    orch = Orchestrator()
    res = orch.run(AnalysisRequest(intent=Intent.ANALYZE_LOGS, raw_input=str(path), options={"enable_llm": False}))
    assert res.status == "ok", res.error
    assert any(h.get("detector") == "hash_ioc" for h in (res.special_hits or []))
    assert any(
        f.kind == FindingKind.HASH_IOC or f.kind.value == "hash_ioc" or "hash" in (f.tags or [])
        for f in res.findings
    )