"""Golden-case evaluation pack for DDX quality metrics."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from athena.hypotheses.whatif import what_if
from athena.models.contracts import AnalysisRequest, Intent
from athena.orchestrator.orchestrator import Orchestrator


def default_golden_dir() -> Path:
    return Path(__file__).resolve().parents[1] / "data" / "golden"


def load_golden_cases(golden_dir: str | Path | None = None) -> list[dict[str, Any]]:
    root = Path(golden_dir) if golden_dir else default_golden_dir()
    cases: list[dict[str, Any]] = []
    if not root.exists():
        return cases
    for p in sorted(root.glob("*.json")):
        try:
            obj = json.loads(p.read_text(encoding="utf-8-sig"))
            if isinstance(obj, dict) and obj.get("id"):
                obj["_path"] = str(p)
                cases.append(obj)
        except Exception:
            continue
    return cases


def evaluate_case(
    spec: dict[str, Any],
    *,
    repo_root: Path | None = None,
    orch: Orchestrator | None = None,
) -> dict[str, Any]:
    root = repo_root or Path(__file__).resolve().parents[2]
    fixture = spec.get("fixture")
    if not fixture:
        return {"id": spec.get("id"), "ok": False, "error": "missing fixture"}
    fpath = Path(fixture)
    if not fpath.is_absolute():
        fpath = root / fixture
    if not fpath.exists():
        return {"id": spec.get("id"), "ok": False, "error": f"fixture missing: {fpath}"}

    engine = orch or Orchestrator()
    result = engine.run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=str(fpath),
            options={
                "enable_llm": False,
                "persist_memory": False,
                "enable_memory": False,
            },
        )
    )
    out: dict[str, Any] = {
        "id": spec.get("id"),
        "fixture": str(fpath),
        "status": result.status,
        "checks": {},
        "ok": result.status == "ok",
    }
    if result.status != "ok":
        out["error"] = result.error
        out["ok"] = False
        return out

    dx = result.diagnosis or {}
    hyps = dx.get("hypotheses") or []
    lead = next(
        (h for h in hyps if h.get("hypothesis_id") == dx.get("leading_hypothesis_id")),
        hyps[0] if hyps else {},
    )
    lead_kind = lead.get("kind")
    out["leading_kind"] = lead_kind
    out["leading_confidence"] = lead.get("confidence")
    out["hypothesis_count"] = len(hyps)

    expected_kinds = [str(x) for x in (spec.get("expected_leading_kinds") or [])]
    if expected_kinds:
        ok_kind = lead_kind in expected_kinds
        out["checks"]["leading_kind"] = {
            "ok": ok_kind,
            "expected": expected_kinds,
            "got": lead_kind,
        }
        out["ok"] = out["ok"] and ok_kind

    min_conf = spec.get("min_leading_confidence")
    if min_conf is not None:
        ok_c = float(lead.get("confidence") or 0) >= float(min_conf)
        out["checks"]["min_confidence"] = {
            "ok": ok_c,
            "expected_ge": min_conf,
            "got": lead.get("confidence"),
        }
        out["ok"] = out["ok"] and ok_c

    want_det = [str(x) for x in (spec.get("expect_special_detectors") or [])]
    if want_det:
        got = {str(h.get("detector")) for h in (result.special_hits or [])}
        missing = [d for d in want_det if d not in got]
        ok_d = not missing
        out["checks"]["special_detectors"] = {
            "ok": ok_d,
            "expected": want_det,
            "got": sorted(got),
            "missing": missing,
        }
        out["ok"] = out["ok"] and ok_d

    return _maybe_whatif(out, spec, hyps, lead)


def _maybe_whatif(
    out: dict[str, Any],
    spec: dict[str, Any],
    hyps: list,
    lead: dict,
) -> dict[str, Any]:
    wspec = spec.get("whatif") or {}
    if not wspec or not hyps:
        return out
    drop_ids: list[str] = []
    contains = str(wspec.get("drop_claim_contains") or "").lower()
    if contains:
        for c in lead.get("claims") or []:
            if contains in str(c.get("statement") or "").lower() and c.get("polarity") == "support":
                drop_ids.append(c.get("claim_id"))
                break
    if not drop_ids:
        supports = [c for c in (lead.get("claims") or []) if c.get("polarity") == "support"]
        if supports:
            supports.sort(key=lambda c: float(c.get("weight") or 0), reverse=True)
            drop_ids = [supports[0].get("claim_id")]
    report = what_if(hyps, drop_claim_ids=[x for x in drop_ids if x])
    out["whatif"] = {
        "drop_claim_ids": drop_ids,
        "leader_flipped": report.get("leader_flipped"),
        "after_conf": report.get("after_leading_confidence"),
        "after_title": report.get("after_leading_title"),
    }
    if "expect_leader_flip" in wspec:
        ok_f = bool(report.get("leader_flipped")) == bool(wspec.get("expect_leader_flip"))
        out["checks"]["whatif_flip"] = {
            "ok": ok_f,
            "expected": wspec.get("expect_leader_flip"),
            "got": report.get("leader_flipped"),
        }
        out["ok"] = out["ok"] and ok_f
    if wspec.get("max_after_conf") is not None:
        got = float(report.get("after_leading_confidence") or 1)
        ok_m = got <= float(wspec["max_after_conf"])
        out["checks"]["whatif_max_conf"] = {
            "ok": ok_m,
            "expected_le": wspec["max_after_conf"],
            "got": got,
        }
        out["ok"] = out["ok"] and ok_m
    return out


def run_eval_pack(
    golden_dir: str | Path | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    specs = load_golden_cases(golden_dir)
    orch = Orchestrator()
    results = [evaluate_case(s, repo_root=repo_root, orch=orch) for s in specs]
    passed = sum(1 for r in results if r.get("ok"))
    return {
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "pass_rate": (passed / len(results)) if results else 0.0,
        "results": results,
    }
