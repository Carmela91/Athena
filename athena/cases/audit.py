"""Append-only hash-chained audit trail for case actions."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4


def default_audit_dir() -> Path:
    return Path(__file__).resolve().parents[1] / "data" / "audit"


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str, separators=(",", ":"))


class AuditTrail:
    """
    Immutable-ish audit log (append-only JSONL) with hash chaining.
    Each line: {seq, ts, case_id, actor, action, detail, prev_hash, entry_hash}
    """

    def __init__(self, root: str | Path | None = None):
        self.root = Path(root) if root else default_audit_dir()
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, case_id: str) -> Path:
        safe = "".join(c for c in case_id if c.isalnum() or c in "-_")[:80]
        return self.root / f"{safe}.audit.jsonl"

    def _last_hash(self, path: Path) -> tuple[int, str]:
        if not path.exists():
            return 0, "GENESIS"
        last = None
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    last = line
        if not last:
            return 0, "GENESIS"
        try:
            obj = json.loads(last)
            return int(obj.get("seq") or 0), str(obj.get("entry_hash") or "GENESIS")
        except Exception:
            return 0, "GENESIS"

    def append(
        self,
        case_id: str,
        action: str,
        *,
        actor: str = "system",
        detail: str | dict[str, Any] = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        path = self._path(case_id)
        seq, prev = self._last_hash(path)
        seq += 1
        payload = {
            "seq": seq,
            "ts": _utcnow(),
            "case_id": case_id,
            "actor": actor,
            "action": action,
            "detail": detail if isinstance(detail, str) else detail,
            "metadata": metadata or {},
            "prev_hash": prev,
            "entry_id": f"aud-{uuid4().hex[:10]}",
        }
        body = {k: v for k, v in payload.items() if k != "entry_hash"}
        digest = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
        payload["entry_hash"] = digest
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False, default=str) + "\n")
        return payload

    def read(self, case_id: str, limit: int = 500) -> list[dict[str, Any]]:
        path = self._path(case_id)
        if not path.exists():
            return []
        rows = []
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except Exception:
                    continue
        return rows[-limit:]

    def verify(self, case_id: str) -> dict[str, Any]:
        rows = self.read(case_id, limit=100000)
        if not rows:
            return {"ok": True, "entries": 0, "message": "empty trail"}
        prev = "GENESIS"
        for i, row in enumerate(rows, start=1):
            if int(row.get("seq") or 0) != i:
                return {"ok": False, "at": i, "reason": "seq_gap", "entries": len(rows)}
            if str(row.get("prev_hash")) != prev:
                return {"ok": False, "at": i, "reason": "prev_hash_mismatch", "entries": len(rows)}
            body = {k: v for k, v in row.items() if k != "entry_hash"}
            expect = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
            if expect != row.get("entry_hash"):
                return {"ok": False, "at": i, "reason": "entry_hash_mismatch", "entries": len(rows)}
            prev = row["entry_hash"]
        return {"ok": True, "entries": len(rows), "tip": prev}
