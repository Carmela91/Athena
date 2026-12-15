"""Case Workbench — lifecycle, notes, what-if history, feedback, package export."""

from __future__ import annotations

import json
import shutil
import zipfile
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any
from uuid import uuid4

from athena.cases.audit import AuditTrail
from athena.hypotheses.weights import WeightStore


def default_cases_dir() -> Path:
    return Path(__file__).resolve().parents[1] / "data" / "cases"


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_id(prefix: str = "case") -> str:
    return f"{prefix}-{uuid4().hex[:10]}"


class CaseStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"
    TRUE_POSITIVE = "true_positive"


class CaseWorkbench:
    """Filesystem-backed investigative cases (JSON per case)."""

    def __init__(
        self,
        root: str | Path | None = None,
        weights: WeightStore | None = None,
        audit: AuditTrail | None = None,
    ):
        self.root = Path(root) if root else default_cases_dir()
        self.root.mkdir(parents=True, exist_ok=True)
        self.weights = weights or WeightStore()
        self.audit = audit or AuditTrail()

    def _path(self, case_id: str) -> Path:
        safe = "".join(c for c in case_id if c.isalnum() or c in "-_")[:80]
        return self.root / f"{safe}.json"

    def list_cases(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = []
        for p in sorted(self.root.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
            try:
                data = json.loads(p.read_text(encoding="utf-8-sig"))
            except Exception:
                continue
            rows.append(
                {
                    "case_id": data.get("case_id"),
                    "title": data.get("title"),
                    "status": data.get("status"),
                    "source_file": data.get("source_file"),
                    "created_at": data.get("created_at"),
                    "updated_at": data.get("updated_at"),
                    "analyst": data.get("analyst"),
                    "tags": data.get("tags") or [],
                    "notes_count": len(data.get("notes") or []),
                    "whatif_count": len(data.get("whatif_history") or []),
                    "feedback_count": len(data.get("feedback") or []),
                    "leading_kind": ((data.get("diagnosis") or {}).get("hypotheses") or [{}])[0].get("kind")
                    if (data.get("diagnosis") or {}).get("hypotheses")
                    else None,
                    "risk_level": ((data.get("analysis") or {}).get("risk") or {}).get("level"),
                }
            )
            if len(rows) >= limit:
                break
        return rows

    def get(self, case_id: str) -> dict[str, Any] | None:
        path = self._path(case_id)
        if not path.exists():
            # try scan by id field
            for p in self.root.glob("*.json"):
                try:
                    data = json.loads(p.read_text(encoding="utf-8-sig"))
                except Exception:
                    continue
                if data.get("case_id") == case_id:
                    return data
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8-sig"))
        except Exception:
            return None

    def save(self, case: dict[str, Any]) -> dict[str, Any]:
        case = dict(case)
        case["updated_at"] = _utcnow()
        cid = case.get("case_id") or _new_id()
        case["case_id"] = cid
        path = self._path(cid)
        path.write_text(json.dumps(case, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        return case

    def create_from_analysis(
        self,
        analysis: dict[str, Any] | Any,
        *,
        title: str | None = None,
        analyst: str = "analyst",
        tags: list[str] | None = None,
        status: CaseStatus | str = CaseStatus.OPEN,
        case_id: str | None = None,
    ) -> dict[str, Any]:
        if hasattr(analysis, "to_legacy_dict"):
            data = analysis.to_legacy_dict()
        elif hasattr(analysis, "model_dump"):
            data = analysis.model_dump(mode="json")
        else:
            data = dict(analysis)

        dx = data.get("diagnosis") or {}
        status_v = status.value if isinstance(status, CaseStatus) else str(status)
        source = data.get("source_file") or data.get("file") or ""
        cid = case_id or _new_id("case")
        rec = {
            "case_id": cid,
            "title": title or f"Case {Path(str(source)).name or cid}",
            "status": status_v,
            "source_file": str(source),
            "analyst": analyst,
            "tags": list(tags or []),
            "created_at": _utcnow(),
            "updated_at": _utcnow(),
            "severity_override": None,
            "severity_override_reason": None,
            "analysis": data,
            "diagnosis": dx,
            "fingerprint": dx.get("case_fingerprint") or {},
            "notes": [],
            "whatif_history": [],
            "feedback": [],
            "activity": [
                {
                    "ts": _utcnow(),
                    "actor": analyst,
                    "action": "created",
                    "detail": f"status={status_v}",
                }
            ],
        }
        saved = self.save(rec)
        try:
            self.audit.append(
                cid,
                "created",
                actor=analyst,
                detail={"status": status_v, "source_file": str(source), "title": saved.get("title")},
            )
        except Exception:
            pass
        return saved


    def set_status(self, case_id: str, status: CaseStatus | str, analyst: str = "analyst", reason: str = "") -> dict[str, Any]:
        case = self.get(case_id)
        if not case:
            raise KeyError(f"case not found: {case_id}")
        status_v = status.value if isinstance(status, CaseStatus) else str(status)
        old = case.get("status")
        case["status"] = status_v
        case.setdefault("activity", []).append({
            "ts": _utcnow(), "actor": analyst, "action": "status_change",
            "detail": f"{old} -> {status_v}" + (f" ({reason})" if reason else ""),
        })
        if reason:
            case.setdefault("notes", []).append({
                "note_id": _new_id("note"), "ts": _utcnow(), "author": analyst,
                "text": f"[status:{status_v}] {reason}", "tags": ["status"],
            })
        saved = self.save(case)
        try:
            self.audit.append(
                case_id,
                "status_change",
                actor=analyst,
                detail={"from": old, "to": status_v, "reason": reason},
            )
        except Exception:
            pass
        return saved

    def add_note(self, case_id: str, text: str, analyst: str = "analyst", tags: list[str] | None = None) -> dict[str, Any]:
        case = self.get(case_id)
        if not case:
            raise KeyError(f"case not found: {case_id}")
        note = {"note_id": _new_id("note"), "ts": _utcnow(), "author": analyst, "text": text, "tags": list(tags or [])}
        case.setdefault("notes", []).append(note)
        case.setdefault("activity", []).append({"ts": _utcnow(), "actor": analyst, "action": "note", "detail": text[:120]})
        saved = self.save(case)
        try:
            self.audit.append(case_id, "note", actor=analyst, detail={"text": text[:200], "tags": list(tags or [])})
        except Exception:
            pass
        return saved

    def set_severity_override(self, case_id: str, level: str, reason: str, analyst: str = "analyst") -> dict[str, Any]:
        case = self.get(case_id)
        if not case:
            raise KeyError(f"case not found: {case_id}")
        if not reason.strip():
            raise ValueError("severity override requires a reason")
        case["severity_override"] = level
        case["severity_override_reason"] = reason
        case.setdefault("activity", []).append({
            "ts": _utcnow(), "actor": analyst, "action": "severity_override",
            "detail": f"{level}: {reason[:160]}",
        })
        saved = self.save(case)
        try:
            self.audit.append(
                case_id,
                "severity_override",
                actor=analyst,
                detail={"level": level, "reason": reason[:300]},
            )
        except Exception:
            pass
        return saved

    def add_whatif(self, case_id: str, whatif_report: dict[str, Any], analyst: str = "analyst", label: str = "") -> dict[str, Any]:
        case = self.get(case_id)
        if not case:
            raise KeyError(f"case not found: {case_id}")
        entry = {
            "entry_id": _new_id("wif"), "ts": _utcnow(), "analyst": analyst,
            "label": label or whatif_report.get("interpretation") or "what-if",
            "drop_claim_ids": whatif_report.get("drop_claim_ids") or [],
            "drop_event_indices": whatif_report.get("drop_event_indices") or [],
            "leader_flipped": whatif_report.get("leader_flipped"),
            "before_leading_title": whatif_report.get("before_leading_title"),
            "after_leading_title": whatif_report.get("after_leading_title"),
            "before_leading_confidence": whatif_report.get("before_leading_confidence"),
            "after_leading_confidence": whatif_report.get("after_leading_confidence"),
            "report": whatif_report,
        }
        case.setdefault("whatif_history", []).append(entry)
        case.setdefault("activity", []).append({
            "ts": _utcnow(), "actor": analyst, "action": "whatif",
            "detail": f"flip={entry['leader_flipped']} {entry['label'][:80]}",
        })
        saved = self.save(case)
        try:
            self.audit.append(
                case_id,
                "whatif",
                actor=analyst,
                detail={
                    "leader_flipped": entry.get("leader_flipped"),
                    "label": entry.get("label"),
                    "drop_claim_ids": entry.get("drop_claim_ids"),
                },
            )
        except Exception:
            pass
        return saved


    def add_feedback(
        self,
        case_id: str,
        *,
        label: str,
        claim: dict[str, Any],
        hypothesis_kind: str | None = None,
        analyst: str = "analyst",
        note: str = "",
        apply_weights: bool = True,
    ) -> dict[str, Any]:
        case = self.get(case_id)
        if not case:
            raise KeyError(f"case not found: {case_id}")
        weight_entry = None
        if apply_weights:
            weight_entry = self.weights.record_feedback(
                label=label, claim=claim, hypothesis_kind=hypothesis_kind,
                analyst=analyst, case_id=case_id, note=note,
            )
        fb = {
            "feedback_id": _new_id("fb"), "ts": _utcnow(), "analyst": analyst,
            "label": "tp" if str(label).lower() in {"tp", "true_positive"} else "fp",
            "claim_id": claim.get("claim_id"), "statement": claim.get("statement"),
            "polarity": claim.get("polarity"), "source": claim.get("source"),
            "hypothesis_kind": hypothesis_kind, "note": note, "weight_entry": weight_entry,
        }
        case.setdefault("feedback", []).append(fb)
        case.setdefault("activity", []).append({
            "ts": _utcnow(), "actor": analyst, "action": "feedback",
            "detail": f"{fb['label']} on claim {str(claim.get('statement') or '')[:80]}",
        })
        saved = self.save(case)
        try:
            self.audit.append(
                case_id,
                "feedback",
                actor=analyst,
                detail={"label": fb.get("label"), "claim_id": fb.get("claim_id"), "statement": (fb.get("statement") or "")[:160]},
            )
        except Exception:
            pass
        return saved

    def export_package(self, case_id: str, output_zip: str | Path, *, redact: bool = False, redact_salt: str = "athena") -> Path:
        import shutil, zipfile
        case = self.get(case_id)
        if not case:
            raise KeyError(f"case not found: {case_id}")
        out = Path(output_zip)
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.with_suffix(".pack_tmp")
        if tmp.exists():
            shutil.rmtree(tmp, ignore_errors=True)
        tmp.mkdir(parents=True)
        payload = case
        if redact:
            from athena.export.redaction import redact_obj
            payload = redact_obj(case, salt=redact_salt)
        (tmp / "case.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        md = [f"# Athena Case Package — {case.get('case_id')}",
              f"- title: {case.get('title')}", f"- status: {case.get('status')}",
              f"- source: {case.get('source_file')}", f"- analyst: {case.get('analyst')}",
              f"- created: {case.get('created_at')}", f"- updated: {case.get('updated_at')}", "", "## Notes"]
        for n in case.get("notes") or []:
            md.append(f"- [{n.get('ts')}] {n.get('author')}: {n.get('text')}")
        md += ["", "## What-if history"]
        for w in case.get("whatif_history") or []:
            md.append(f"- [{w.get('ts')}] flip={w.get('leader_flipped')} {w.get('before_leading_title')} -> {w.get('after_leading_title')}")
        md += ["", "## Feedback TP/FP"]
        for f in case.get("feedback") or []:
            md.append(f"- [{f.get('ts')}] {f.get('label')}: {f.get('statement')}")
        (tmp / "case_summary.md").write_text("\n".join(md), encoding="utf-8")
        (tmp / "fingerprint.json").write_text(json.dumps((payload.get("fingerprint") if redact else case.get("fingerprint")) or {}, indent=2, ensure_ascii=False), encoding="utf-8")
        (tmp / "diagnosis.json").write_text(json.dumps((payload.get("diagnosis") if redact else case.get("diagnosis")) or {}, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        (tmp / "whatif_history.json").write_text(json.dumps((payload.get("whatif_history") if redact else case.get("whatif_history")) or [], indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        try:
            trail = self.audit.read(case_id)
            if redact:
                from athena.export.redaction import redact_obj
                trail = redact_obj(trail, salt=redact_salt)
            (tmp / "audit_trail.json").write_text(json.dumps(trail, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
            ver = self.audit.verify(case_id)
            (tmp / "audit_verify.json").write_text(json.dumps(ver, indent=2), encoding="utf-8")
        except Exception:
            pass
        if out.exists():
            out.unlink()
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for fp in tmp.rglob("*"):
                if fp.is_file():
                    zf.write(fp, arcname=fp.relative_to(tmp).as_posix())
        shutil.rmtree(tmp, ignore_errors=True)
        try:
            self.audit.append(
                case_id,
                "export_package",
                actor="system",
                detail={"path": str(out), "redact": bool(redact)},
            )
        except Exception:
            pass
        return out

    def delete(self, case_id: str) -> bool:
        path = self._path(case_id)
        if path.exists():
            path.unlink()
            return True
        case = self.get(case_id)
        if not case:
            return False
        p2 = self._path(case["case_id"])
        if p2.exists():
            p2.unlink()
            return True
        return False

    def get_audit(self, case_id: str, limit: int = 500) -> list[dict[str, Any]]:
        return self.audit.read(case_id, limit=limit)

    def verify_audit(self, case_id: str) -> dict[str, Any]:
        return self.audit.verify(case_id)
