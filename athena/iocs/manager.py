"""Local IOC import/export helpers (hash-first, KG-backed, no cloud)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from athena.engines.soc.detectors.hash_ioc import load_hash_iocs_file

SUPPORTED_HASH = {"md5", "sha1", "sha256"}
SUPPORTED_NET = {"ip", "domain", "url", "email"}
SUPPORTED = SUPPORTED_HASH | SUPPORTED_NET | {"unknown"}


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_ioc_item(item: Any, default_source: str = "import") -> dict | None:
    """Accept dict or bare string hash/ip-like values."""
    if isinstance(item, str):
        v = item.strip().lower()
        if len(v) == 64 and all(c in "0123456789abcdef" for c in v):
            return {"type": "sha256", "value": v, "confidence": 0.8, "source": default_source}
        if len(v) == 40 and all(c in "0123456789abcdef" for c in v):
            return {"type": "sha1", "value": v, "confidence": 0.8, "source": default_source}
        if len(v) == 32 and all(c in "0123456789abcdef" for c in v):
            return {"type": "md5", "value": v, "confidence": 0.8, "source": default_source}
        if "." in v and v.replace(".", "").isdigit():
            return {"type": "ip", "value": v, "confidence": 0.6, "source": default_source}
        if "." in v and " " not in v:
            return {"type": "domain", "value": v, "confidence": 0.6, "source": default_source}
        return {"type": "unknown", "value": item.strip(), "confidence": 0.4, "source": default_source}

    if not isinstance(item, dict):
        return None

    t = (item.get("type") or item.get("ioc_type") or "").lower().strip()
    v = (item.get("value") or item.get("ioc") or item.get("indicator") or "").strip()
    if not v and item.get("sha256"):
        t, v = "sha256", str(item["sha256"]).strip()
    if not v and item.get("sha1"):
        t, v = "sha1", str(item["sha1"]).strip()
    if not v and item.get("md5"):
        t, v = "md5", str(item["md5"]).strip()
    if not v:
        return None
    if not t:
        # infer
        norm = normalize_ioc_item(v, default_source)
        t = norm["type"] if norm else "unknown"
    if t not in SUPPORTED:
        t = "unknown"
    out = {
        "type": t,
        "value": v.lower() if t in SUPPORTED_HASH else v,
        "confidence": float(item.get("confidence") or 0.8),
        "source": str(item.get("source") or default_source),
        "tags": list(item.get("tags") or []),
        "mitre": list(item.get("mitre") or item.get("mitre_ids") or []),
        "note": item.get("note") or item.get("description"),
    }
    return out


def parse_iocs_document(path: str | Path) -> list[dict]:
    path = Path(path)
    text = path.read_text(encoding="utf-8-sig")
    # plain text: one IOC per line
    if path.suffix.lower() in {".txt", ".lst"}:
        items = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            n = normalize_ioc_item(line, default_source=path.name)
            if n:
                items.append(n)
        return items

    data = json.loads(text)
    raw_items: list[Any]
    if isinstance(data, list):
        raw_items = data
    elif isinstance(data, dict):
        raw_items = data.get("iocs") or data.get("indicators") or data.get("objects") or []
        if not raw_items and any(k in data for k in ("md5", "sha1", "sha256", "value")):
            raw_items = [data]
    else:
        raw_items = []

    source = path.name
    if isinstance(data, dict):
        source = str(data.get("source") or path.name)
    out = []
    for item in raw_items:
        n = normalize_ioc_item(item, default_source=source)
        if n:
            out.append(n)
    return out


def import_iocs_to_kg(kg, path: str | Path) -> dict[str, Any]:
    """Import IOC file into KG. Returns stats."""
    path = Path(path)
    # fast path for hash-only seed format
    if path.suffix.lower() == ".json":
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict) and isinstance(data.get("iocs"), list):
                # prefer generic path below for tags/mitre fidelity
                pass
        except Exception:
            pass

    items = parse_iocs_document(path)
    added = 0
    skipped = 0
    by_type: dict[str, int] = {}
    for item in items:
        t = item["type"]
        v = item["value"]
        if t in SUPPORTED_HASH:
            # use dedicated loader semantics + tags
            links = [("ASSOCIATED_WITH", "technique", str(m).upper()) for m in item.get("mitre") or []]
            kg.add_ioc(t, v, confidence=float(item["confidence"]), source=item["source"], links=links)
            kg.upsert_node(
                "ioc",
                f"{t}:{v.lower()}",
                v,
                {
                    "type": t,
                    "value": v,
                    "confidence": float(item["confidence"]),
                    "source": item["source"],
                    "tags": item.get("tags") or [],
                    "mitre": item.get("mitre") or [],
                    "note": item.get("note"),
                    "imported_at": _utcnow(),
                },
            )
            added += 1
            by_type[t] = by_type.get(t, 0) + 1
        elif t in SUPPORTED_NET | {"unknown"}:
            links = [("ASSOCIATED_WITH", "technique", str(m).upper()) for m in item.get("mitre") or []]
            ioc_id = f"{t}:{v.lower()}"
            kg.add_ioc(t, v, confidence=float(item["confidence"]), source=item["source"], links=links)
            kg.upsert_node(
                "ioc",
                ioc_id,
                v,
                {
                    "type": t,
                    "value": v,
                    "confidence": float(item["confidence"]),
                    "source": item["source"],
                    "tags": item.get("tags") or [],
                    "mitre": item.get("mitre") or [],
                    "note": item.get("note"),
                    "imported_at": _utcnow(),
                },
            )
            added += 1
            by_type[t] = by_type.get(t, 0) + 1
        else:
            skipped += 1

    return {
        "path": str(path),
        "added": added,
        "skipped": skipped,
        "by_type": by_type,
        "total_parsed": len(items),
        "imported_at": _utcnow(),
    }


def list_iocs(kg, ioc_type: str | None = None, limit: int = 200) -> list[dict]:
    rows = []
    for node in kg.iter_iocs():
        props = node.get("properties") or {}
        t = (props.get("type") or "").lower()
        if ioc_type and t != ioc_type.lower():
            continue
        rows.append(
            {
                "id": node.get("id"),
                "type": t,
                "value": props.get("value") or node.get("name"),
                "confidence": props.get("confidence"),
                "source": props.get("source"),
                "tags": props.get("tags") or [],
                "mitre": props.get("mitre") or [],
                "note": props.get("note"),
            }
        )
        if len(rows) >= limit:
            break
    return rows


def export_iocs_json(kg, output_path: str | Path, ioc_type: str | None = None) -> dict:
    items = list_iocs(kg, ioc_type=ioc_type, limit=100000)
    doc = {
        "version": "1.0",
        "source": "athena-local-kg",
        "exported_at": _utcnow(),
        "count": len(items),
        "iocs": items,
    }
    path = Path(output_path)
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
    return {"path": str(path), "count": len(items)}
