"""Local claim-weight learning from analyst TP/FP feedback."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from athena.hypotheses.schema import Claim, Hypothesis


def default_weights_path() -> Path:
    return Path(__file__).resolve().parents[1] / "data" / "weights" / "claim_weights.json"


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def statement_key(statement: str) -> str:
    s = " ".join(str(statement or "").lower().split())
    return hashlib.sha1(s.encode("utf-8")).hexdigest()[:12]


def claim_weight_keys(claim: Claim | dict[str, Any], hypothesis_kind: str | None = None) -> list[str]:
    if isinstance(claim, dict):
        src = str(claim.get("source") or "engine")
        pol = str(claim.get("polarity") or "support")
        stmt = str(claim.get("statement") or "")
        mitre = claim.get("mitre_ids") or []
    else:
        src = str(claim.source or "engine")
        pol = claim.polarity.value if hasattr(claim.polarity, "value") else str(claim.polarity)
        stmt = claim.statement or ""
        mitre = claim.mitre_ids or []
    keys = [f"stmt:{statement_key(stmt)}", f"src:{src}:{pol}"]
    if hypothesis_kind:
        keys.append(f"kind:{hypothesis_kind}:{src}:{pol}")
        keys.append(f"kind:{hypothesis_kind}:{pol}")
    for m in list(mitre)[:3]:
        keys.append(f"mitre:{str(m).upper()}:{pol}")
    keys.append(f"pol:{pol}")
    return keys


class WeightStore:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else default_weights_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._data = self._load()

    def _load(self) -> dict[str, Any]:
        if self.path.exists():
            try:
                return json.loads(self.path.read_text(encoding="utf-8-sig"))
            except Exception:
                pass
        return {"version": 1, "updated_at": None, "multipliers": {}, "history": []}

    def save(self) -> None:
        self._data["updated_at"] = _utcnow()
        self.path.write_text(json.dumps(self._data, indent=2, ensure_ascii=False), encoding="utf-8")

    @property
    def multipliers(self) -> dict[str, float]:
        return dict(self._data.get("multipliers") or {})

    def get_multiplier(self, keys: list[str], default: float = 1.0) -> float:
        mults = self._data.get("multipliers") or {}
        for k in keys:
            if k in mults:
                try:
                    return float(mults[k])
                except (TypeError, ValueError):
                    continue
        return default

    def apply_to_hypotheses(self, hyps: list[Hypothesis]) -> list[Hypothesis]:
        for h in hyps:
            kind = h.kind.value if hasattr(h.kind, "value") else str(h.kind)
            for c in h.claims:
                keys = claim_weight_keys(c, kind)
                m = self.get_multiplier(keys, 1.0)
                if m != 1.0:
                    c.weight = round(max(0.05, float(c.weight) * m), 4)
                    meta = dict(c.metadata or {})
                    meta["weight_multiplier"] = m
                    meta["weight_keys"] = keys[:4]
                    c.metadata = meta
        return hyps


    def record_feedback(
        self,
        *,
        label: str,
        claim: Claim | dict[str, Any] | None = None,
        statement: str | None = None,
        source: str | None = None,
        polarity: str | None = None,
        hypothesis_kind: str | None = None,
        mitre_ids: list[str] | None = None,
        factor: float | None = None,
        analyst: str = "analyst",
        case_id: str | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        label = str(label or "").lower().strip()
        if label not in {"tp", "fp", "true_positive", "false_positive"}:
            raise ValueError("label must be tp or fp")
        is_tp = label in {"tp", "true_positive"}

        if claim is not None:
            if isinstance(claim, dict):
                statement = statement or claim.get("statement")
                source = source or claim.get("source")
                polarity = polarity or str(claim.get("polarity") or "support")
                mitre_ids = mitre_ids or list(claim.get("mitre_ids") or [])
            else:
                statement = statement or claim.statement
                source = source or claim.source
                polarity = polarity or (
                    claim.polarity.value if hasattr(claim.polarity, "value") else str(claim.polarity)
                )
                mitre_ids = mitre_ids or list(claim.mitre_ids or [])

        polarity = str(polarity or "support")
        source = str(source or "engine")
        fake = {
            "statement": statement or "",
            "source": source,
            "polarity": polarity,
            "mitre_ids": mitre_ids or [],
        }
        keys = claim_weight_keys(fake, hypothesis_kind)
        primary = keys[0]
        if factor is None:
            factor = 1.12 if is_tp else 0.88

        mults = self._data.setdefault("multipliers", {})
        old = float(mults.get(primary, 1.0))
        new = max(0.25, min(3.0, old * float(factor)))
        mults[primary] = round(new, 4)

        src_key = f"src:{source}:{polarity}"
        old_s = float(mults.get(src_key, 1.0))
        soft = 1.04 if is_tp else 0.96
        mults[src_key] = round(max(0.4, min(2.5, old_s * soft)), 4)

        entry = {
            "ts": _utcnow(),
            "label": "tp" if is_tp else "fp",
            "primary_key": primary,
            "keys": keys,
            "old_multiplier": old,
            "new_multiplier": mults[primary],
            "factor": factor,
            "statement": (statement or "")[:200],
            "source": source,
            "polarity": polarity,
            "hypothesis_kind": hypothesis_kind,
            "analyst": analyst,
            "case_id": case_id,
            "note": note,
        }
        hist = self._data.setdefault("history", [])
        hist.append(entry)
        self._data["history"] = hist[-500:]
        self.save()
        return entry

    def summary(self) -> dict[str, Any]:
        mults = self.multipliers
        return {
            "path": str(self.path),
            "count": len(mults),
            "updated_at": self._data.get("updated_at"),
            "history_len": len(self._data.get("history") or []),
            "top_boosted": sorted(((k, v) for k, v in mults.items() if v > 1.0), key=lambda x: -x[1])[:8],
            "top_reduced": sorted(((k, v) for k, v in mults.items() if v < 1.0), key=lambda x: x[1])[:8],
        }
