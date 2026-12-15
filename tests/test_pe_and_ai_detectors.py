import os
import struct
from pathlib import Path

os.environ.setdefault("ATHENA_OFFLINE_LLM", "1")
os.environ.setdefault("ATHENA_SKIP_MITRE", "1")

from athena.engines.soc.detectors.ai_agent_abuse import AiAgentAbuseDetector
from athena.engines.soc.detectors.pe_triage import PeTriageDetector
from athena.hypotheses.schema import HypothesisKind
from athena.models.contracts import AnalysisRequest, Intent
from athena.orchestrator.orchestrator import Orchestrator

ROOT = Path(__file__).resolve().parents[1]


def _minimal_pe(tmp_path: Path) -> Path:
    """Build a tiny synthetic PE-like file with MZ+PE headers (no full validity required for parser paths)."""
    # Use a real small approach: copy structure enough for MZ/PE parse failure-safe
    # Better: create file that at least has MZ and PE signature so triage_file runs
    data = bytearray(4096)
    data[0:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", data, 0x3C, e_lfanew)
    data[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
    # COFF
    struct.pack_into("<H", data, e_lfanew + 4, 0x8664)  # machine
    struct.pack_into("<H", data, e_lfanew + 6, 1)  # sections
    struct.pack_into("<H", data, e_lfanew + 20, 0xF0)  # size optional header
    struct.pack_into("<H", data, e_lfanew + 24, 0x20B)  # PE32+
    # one section header after optional
    sec_off = e_lfanew + 24 + 0xF0
    data[sec_off:sec_off + 8] = b".upx0\x00\x00\x00"
    struct.pack_into("<I", data, sec_off + 8, 0x1000)  # vsize
    struct.pack_into("<I", data, sec_off + 12, 0x1000)  # va
    struct.pack_into("<I", data, sec_off + 16, 0x200)  # raw size
    struct.pack_into("<I", data, sec_off + 20, 0x400)  # raw ptr
    struct.pack_into("<I", data, sec_off + 36, 0xE0000000)  # rwx-ish
    # fill section with high entropy-ish data
    for i in range(0x400, 0x600):
        data[i] = (i * 17 + 31) & 0xFF
    path = tmp_path / "sample.exe"
    path.write_bytes(bytes(data))
    return path


def test_pe_triage_on_synthetic_file(tmp_path):
    pe = _minimal_pe(tmp_path)
    det = PeTriageDetector()
    report = det.triage_file(str(pe))
    assert report is not None
    assert "metadata" in report
    assert report["metadata"].get("machine_name") in {"amd64", "unknown", "i386"}
    hits = det.scan_events([{"_index": 0, "image": str(pe)}])
    assert hits
    assert hits[0]["detector"] == "pe_triage"
    assert hits[0]["category"] == "pe_triage"


def test_ai_agent_detector_on_fixture():
    import json

    events = json.loads((ROOT / "test_ai_agent_case.json").read_text(encoding="utf-8"))
    for i, e in enumerate(events):
        e["_index"] = e.get("_index", i)
    hits = AiAgentAbuseDetector().scan_events(events)
    assert hits
    rules = {h["rule_id"] for h in hits}
    assert "ai-agent-parent-lolbin" in rules or "ai-agent-tooling-markers" in rules
    assert any(h["detector"] == "ai_agent_abuse" for h in hits)


def test_orchestrator_ai_agent_hypothesis():
    orch = Orchestrator()
    res = orch.run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=str(ROOT / "test_ai_agent_case.json"),
            options={"enable_llm": False, "persist_memory": False},
        )
    )
    assert res.status == "ok"
    special = res.special_hits or []
    assert any(h.get("detector") == "ai_agent_abuse" for h in special)
    kinds = {h.get("kind") for h in (res.diagnosis or {}).get("hypotheses") or []}
    assert "ai_agent_mediated" in kinds or HypothesisKind.AI_AGENT_MEDIATED.value in kinds
    # findings kind
    fkinds = {getattr(f.kind, "value", f.kind) for f in res.findings}
    assert "ai_agent" in fkinds or any("ai" in str(t) for f in res.findings for t in (f.tags or []))
