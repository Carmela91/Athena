"""Alpha sprint: audit trail, redaction, multi-source, eval pack."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_audit_trail_hash_chain(tmp_path: Path):
    from athena.cases.audit import AuditTrail

    trail = AuditTrail(root=tmp_path / "audit")
    cid = "case-alpha-1"
    trail.append(cid, "created", actor="alice", detail={"x": 1})
    trail.append(cid, "note", actor="alice", detail="hello")
    trail.append(cid, "feedback", actor="bob", detail={"label": "tp"})
    rows = trail.read(cid)
    assert len(rows) == 3
    assert rows[0]["prev_hash"] == "GENESIS"
    assert rows[1]["prev_hash"] == rows[0]["entry_hash"]
    ver = trail.verify(cid)
    assert ver["ok"] is True
    assert ver["entries"] == 3


def test_redaction_masks_pii():
    from athena.export.redaction import redact_obj

    obj = {
        "user": "DOMAIN\\jdoe",
        "host": "WS-FINANCE-01",
        "destination_ip": "10.20.30.40",
        "image": r"C:\Users\jdoe\AppData\Local\evil.exe",
        "note": "contact jdoe@corp.local at 10.20.30.40",
        "case_id": "case-keep",
    }
    red = redact_obj(obj, salt="test")
    assert red["case_id"] == "case-keep"
    assert red["user"].startswith("user_")
    assert red["host"].startswith("host_")
    assert "10.20.30.40" not in json.dumps(red)
    assert "jdoe@corp.local" not in json.dumps(red)
    assert red.get("_redacted") is True


def test_multi_source_parser_security_dns():
    from athena.engines.soc.parsers.multi_source import MultiSourceParser

    path = ROOT / "test_windows_security_dns.json"
    events = MultiSourceParser().parse(str(path))
    assert events and "error" not in events[0]
    sources = {e.get("source_type") for e in events}
    assert "windows_security" in sources or any(
        str(e.get("event_id")) in {"4624", "4688"} for e in events
    )
    assert any(e.get("query") or "dns" in str(e.get("source_type")) for e in events)
    assert any(e.get("user") == "jdoe" or "jdoe" in str(e.get("user")) for e in events)


def test_workbench_audit_and_redacted_package(tmp_path: Path):
    from athena.cases.audit import AuditTrail
    from athena.cases.workbench import CaseWorkbench
    from athena.models.contracts import AnalysisRequest, Intent
    from athena.orchestrator.orchestrator import Orchestrator

    wb = CaseWorkbench(root=tmp_path / "cases", audit=AuditTrail(root=tmp_path / "audit"))
    orch = Orchestrator()
    result = orch.run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=str(ROOT / "test.json"),
            options={"enable_llm": False, "enable_memory": False, "persist_memory": False},
        )
    )
    assert result.status == "ok"
    case = wb.create_from_analysis(result, title="alpha", analyst="tester")
    cid = case["case_id"]
    wb.add_note(cid, "note with user jdoe and ip 1.2.3.4", analyst="tester")
    wb.set_status(cid, "in_progress", analyst="tester", reason="triage")
    rows = wb.get_audit(cid)
    assert len(rows) >= 2
    assert wb.verify_audit(cid)["ok"] is True

    out = tmp_path / "pkg.zip"
    wb.export_package(cid, out, redact=True)
    assert out.exists()
    import zipfile

    with zipfile.ZipFile(out) as zf:
        names = zf.namelist()
        assert "case.json" in names
        assert "audit_trail.json" in names or "audit_verify.json" in names
        case_json = json.loads(zf.read("case.json"))
        blob = json.dumps(case_json)
        assert "1.2.3.4" not in blob or case_json.get("_redacted")


def test_eval_pack_runs():
    from athena.eval.runner import run_eval_pack

    report = run_eval_pack()
    assert report["total"] >= 1
    # basic_cmd and multi_source should at least not crash (ok True if status ok)
    by_id = {r["id"]: r for r in report["results"]}
    assert "gc_basic_cmd" in by_id
    assert by_id["gc_basic_cmd"]["status"] == "ok"
    assert by_id["gc_basic_cmd"]["ok"] is True
