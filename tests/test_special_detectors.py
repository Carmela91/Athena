import os
from pathlib import Path

os.environ.setdefault("ATHENA_OFFLINE_LLM", "1")
os.environ.setdefault("ATHENA_SKIP_MITRE", "1")

from athena.engines.soc.detectors.sqli import SqliDetector
from athena.engines.soc.detectors.assembly_malware import AssemblyMalwareDetector
from athena.engines.soc.correlation import CorrelationEngine
from athena.engines.soc.sysmon_parser import SysmonParser
from athena.models.contracts import AnalysisRequest, Intent, FindingKind
from athena.orchestrator.orchestrator import Orchestrator

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "test_sqli_malware.json"


def _events():
    p = SysmonParser()
    data = __import__("json").loads(FIXTURE.read_text(encoding="utf-8-sig"))
    return [p._normalize(e) for e in data]


def test_sqli_detector_finds_union_and_boolean():
    events = _events()
    for i, e in enumerate(events):
        e["_index"] = i
    hits = SqliDetector().scan_events(events)
    assert hits
    rules = {h["rule_id"] for h in hits}
    assert any("union" in r or "boolean" in r or "time" in r for r in rules)
    assert all("event_index" in h and "matched_token" in h and "confidence" in h for h in hits)


def test_assembly_detector_dotnet_and_shellcode():
    events = _events()
    for i, e in enumerate(events):
        e["_index"] = i
    hits = AssemblyMalwareDetector(enable_pe_sniff=False).scan_events(events)
    assert hits
    rules = {h["rule_id"] for h in hits}
    assert any("assembly" in r or "compile" in r or "installutil" in r for r in rules)
    assert any("msfvenom" in (h.get("matched_token") or "").lower() or "sc-" in h["rule_id"] for h in hits)


def test_correlation_includes_special_hits():
    events = _events()
    result = CorrelationEngine().analyze(events)
    assert result.get("special_hits")
    cats = {h.get("category") for h in result["special_hits"]}
    assert "sql_injection" in cats or any(h.get("detector") == "sqli" for h in result["special_hits"])
    assert any(h.get("detector") == "assembly_malware" for h in result["special_hits"])
    assert any(b.get("component") == "special_detector" for b in result["risk"].get("breakdown", []))


def test_orchestrator_findings_kinds_sqli_malware():
    orch = Orchestrator()
    req = AnalysisRequest(
        intent=Intent.ANALYZE_LOGS,
        raw_input=str(FIXTURE),
        options={"enable_llm": False},
    )
    res = orch.run(req)
    assert res.status == "ok"
    kinds = {f.kind for f in res.findings}
    assert FindingKind.SQLI in kinds or any("sqli" in (f.tags or []) for f in res.findings)
    assert FindingKind.ASSEMBLY in kinds or FindingKind.MALWARE in kinds or any(
        t in (f.tags or []) for f in res.findings for t in ("assembly", "malware")
    )
    assert res.special_hits
    # evidence linked
    special_findings = [f for f in res.findings if f.kind in {FindingKind.SQLI, FindingKind.MALWARE, FindingKind.ASSEMBLY}]
    assert special_findings
    assert all(f.evidence_refs for f in special_findings)
