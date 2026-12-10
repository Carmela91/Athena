"""Local hash extraction + KG IOC matching (no cloud)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, Iterable

_MD5 = re.compile(r"\b([a-fA-F0-9]{32})\b")
_SHA1 = re.compile(r"\b([a-fA-F0-9]{40})\b")
_SHA256 = re.compile(r"\b([a-fA-F0-9]{64})\b")
_SYSMon_HASH = re.compile(
    r"(?i)\b(MD5|SHA1|SHA256|IMPHASH)=([a-fA-F0-9]{32,64})\b"
)


class HashIocMatcher:
    """
    Evidence-first hash pipeline:
      1) parse hashes already present in telemetry
      2) optionally hash on-disk Image paths (size-capped)
      3) match against Knowledge Graph IOC nodes (local only)
    """

    version = "1.0"

    def __init__(
        self,
        knowledge_graph=None,
        enable_file_hash: bool = True,
        max_file_hashes: int = 15,
        max_file_mb: int = 20,
    ):
        self.kg = knowledge_graph
        self.enable_file_hash = enable_file_hash
        self.max_file_hashes = max_file_hashes
        self.max_file_mb = max_file_mb

    def scan_events(self, events: list[dict]) -> list[dict[str, Any]]:
        observed = self.collect_hashes(events)
        return self.match_against_kg(observed)

    def collect_hashes(self, events: list[dict]) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        seen: set[tuple[str, str, int | None]] = set()
        files_hashed = 0

        def add(htype: str, value: str, idx: int | None, source: str, field: str | None = None):
            htype = htype.lower()
            value = value.lower()
            key = (htype, value, idx)
            if key in seen:
                return
            seen.add(key)
            found.append(
                {
                    "type": htype,
                    "value": value,
                    "event_index": idx,
                    "source": source,
                    "field": field,
                }
            )

        for ev in events:
            idx = ev.get("_index")
            # Sysmon Hashes field
            raw_hashes = ev.get("hashes") or ev.get("Hashes") or ""
            if raw_hashes:
                for m in _SYSMon_HASH.finditer(str(raw_hashes)):
                    add(m.group(1), m.group(2), idx, "sysmon_hashes", "hashes")
                # bare digests
                for m in _SHA256.finditer(str(raw_hashes)):
                    add("sha256", m.group(1), idx, "sysmon_hashes", "hashes")
                for m in _SHA1.finditer(str(raw_hashes)):
                    if len(m.group(1)) == 40:
                        add("sha1", m.group(1), idx, "sysmon_hashes", "hashes")
                for m in _MD5.finditer(str(raw_hashes)):
                    if len(m.group(1)) == 32:
                        add("md5", m.group(1), idx, "sysmon_hashes", "hashes")

            blob = " ".join(
                str(ev.get(k) or "")
                for k in ("command_line", "image", "query", "url", "message")
            )
            for m in _SHA256.finditer(blob):
                add("sha256", m.group(1), idx, "telemetry_text", "command_line")
            for m in _SHA1.finditer(blob):
                add("sha1", m.group(1), idx, "telemetry_text", "command_line")
            for m in _MD5.finditer(blob):
                add("md5", m.group(1), idx, "telemetry_text", "command_line")

            if self.enable_file_hash and files_hashed < self.max_file_hashes:
                image = ev.get("image") or ev.get("Image")
                if image:
                    digest = self._hash_file(str(image))
                    files_hashed += 1
                    if digest:
                        for htype, value in digest.items():
                            add(htype, value, idx, "file_hash", "image")

        return found

    def _hash_file(self, path_str: str) -> dict[str, str] | None:
        path = Path(path_str)
        try:
            if not path.is_file():
                return None
            size = path.stat().st_size
            if size <= 0 or size > self.max_file_mb * 1024 * 1024:
                return None
            md5 = hashlib.md5()
            sha1 = hashlib.sha1()
            sha256 = hashlib.sha256()
            with path.open("rb") as fh:
                while True:
                    chunk = fh.read(1024 * 1024)
                    if not chunk:
                        break
                    md5.update(chunk)
                    sha1.update(chunk)
                    sha256.update(chunk)
            return {
                "md5": md5.hexdigest(),
                "sha1": sha1.hexdigest(),
                "sha256": sha256.hexdigest(),
            }
        except OSError:
            return None

    def match_against_kg(self, observed: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not observed:
            return []
        kg_index = self._kg_hash_index()
        hits: list[dict[str, Any]] = []
        seen = set()

        for obs in observed:
            htype = obs["type"]
            value = obs["value"]
            key = f"{htype}:{value}"
            # also try generic lookup forms used by kg.add_ioc
            candidates = [
                key,
                value,
                f"ioc:{htype}:{value}",
            ]
            match_node = None
            for cand in candidates:
                if cand in kg_index:
                    match_node = kg_index[cand]
                    break
                # direct kg API
                if self.kg is not None and hasattr(self.kg, "find_ioc"):
                    node = self.kg.find_ioc(htype, value)
                    if node:
                        match_node = node
                        break
            if not match_node:
                continue
            dedup = (htype, value, obs.get("event_index"))
            if dedup in seen:
                continue
            seen.add(dedup)

            props = match_node.get("properties") or {}
            conf = float(props.get("confidence") or match_node.get("confidence") or 0.85)
            mitre = props.get("mitre") or match_node.get("mitre") or ["T1204"]
            if isinstance(mitre, str):
                mitre = [mitre]
            tags = props.get("tags") or match_node.get("tags") or []
            severity = "critical" if conf >= 0.85 else "high" if conf >= 0.7 else "medium"

            hits.append(
                {
                    "detector": "hash_ioc",
                    "rule_id": f"hash-match-{htype}",
                    "title": f"Hash IOC match ({htype})",
                    "severity": severity,
                    "confidence": min(0.99, conf),
                    "weight": 36 if severity == "critical" else 28,
                    "mitre": [str(m).upper() for m in mitre],
                    "event_index": obs.get("event_index"),
                    "field": obs.get("field") or "hashes",
                    "matched_token": value,
                    "snippet": f"{htype}={value} source={obs.get('source')}",
                    "category": "hash_ioc_match",
                    "tags": ["ioc", "hash", htype, "local-kg"] + list(tags),
                    "metadata": {
                        "hash_type": htype,
                        "hash_value": value,
                        "hash_source": obs.get("source"),
                        "kg_node": match_node.get("id") or match_node.get("key"),
                        "kg_name": match_node.get("name"),
                        "kg_properties": props,
                    },
                }
            )
        return hits

    def _kg_hash_index(self) -> dict[str, dict]:
        index: dict[str, dict] = {}
        if self.kg is None:
            return index
        if hasattr(self.kg, "iter_iocs"):
            for node in self.kg.iter_iocs():
                props = node.get("properties") or {}
                t = (props.get("type") or "").lower()
                v = (props.get("value") or node.get("name") or "").lower()
                if t in {"md5", "sha1", "sha256"} and v:
                    index[f"{t}:{v}"] = node
                    index[v] = node
                # node id forms: md5:hex / sha256:hex
                nid = str(node.get("id") or "")
                if ":" in nid:
                    index[nid.lower()] = node
        return index


def load_hash_iocs_file(path: str | Path, kg) -> int:
    """Import local JSON IOC list into KG. Returns number added."""
    import json

    path = Path(path)
    if not path.exists() or kg is None:
        return 0
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    items = data.get("iocs") if isinstance(data, dict) else data
    if not isinstance(items, list):
        return 0
    n = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        t = (item.get("type") or "").lower()
        v = (item.get("value") or "").strip()
        if t not in {"md5", "sha1", "sha256"} or not v:
            continue
        links = []
        for mid in item.get("mitre") or []:
            links.append(("ASSOCIATED_WITH", "technique", str(mid).upper()))
        kg.add_ioc(
            t,
            v,
            confidence=float(item.get("confidence") or 0.8),
            source=str(item.get("source") or data.get("source") or path.name),
            links=links,
        )
        # stash tags/mitre in properties via upsert again
        if hasattr(kg, "upsert_node"):
            kg.upsert_node(
                "ioc",
                f"{t}:{v.lower()}",
                v,
                {
                    "type": t,
                    "value": v,
                    "confidence": float(item.get("confidence") or 0.8),
                    "source": item.get("source") or path.name,
                    "tags": item.get("tags") or [],
                    "mitre": item.get("mitre") or [],
                    "note": item.get("note"),
                },
            )
        n += 1
    return n
