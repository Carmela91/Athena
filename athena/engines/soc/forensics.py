"""IOC extraction and forensic timeline/process-tree builders."""

from __future__ import annotations

import re
from typing import Any

from athena.models.contracts import ForensicBundle, ProcessNode, TimelineEvent

_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
_URL = re.compile(r"https?://[^\s\"'<>]+", re.I)
_DOMAIN = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b", re.I
)
_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
_SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_EMAIL = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")

_DOMAIN_BLOCK = {
    "www.w3.org",
    "schemas.microsoft.com",
    "example.com",
    "localhost",
}


def extract_iocs_from_events(events: list[dict]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(ioc_type: str, value: str, idx: int, conf: float = 0.7):
        key = (ioc_type, value.lower())
        if key in seen:
            return
        # filter noise
        if ioc_type == "domain" and value.lower() in _DOMAIN_BLOCK:
            return
        if ioc_type == "ip" and value.startswith(("0.", "255.", "127.")):
            return
        seen.add(key)
        found.append(
            {
                "type": ioc_type,
                "value": value,
                "event_index": idx,
                "confidence": conf,
            }
        )

    for idx, ev in enumerate(events):
        blob = " ".join(
            str(ev.get(k) or "")
            for k in ("command_line", "image", "hashes", "query", "destination_ip")
        )
        for m in _URL.finditer(blob):
            add("url", m.group(0).rstrip(")].,"), idx, 0.85)
        for m in _IPV4.finditer(blob):
            add("ip", m.group(0), idx, 0.75)
        for m in _SHA256.finditer(blob):
            add("sha256", m.group(0).lower(), idx, 0.9)
        for m in _SHA1.finditer(blob):
            add("sha1", m.group(0).lower(), idx, 0.85)
        for m in _MD5.finditer(blob):
            add("md5", m.group(0).lower(), idx, 0.8)
        for m in _EMAIL.finditer(blob):
            add("email", m.group(0).lower(), idx, 0.7)
        for m in _DOMAIN.finditer(blob):
            d = m.group(0).lower()
            if d.endswith((".exe", ".dll", ".sys", ".bat", ".ps1", ".cmd")):
                continue
            add("domain", d, idx, 0.65)
    return found


def build_timeline(events: list[dict], finding_by_event: dict[int, list[str]] | None = None) -> list[TimelineEvent]:
    finding_by_event = finding_by_event or {}
    ordered = list(enumerate(events))
    # prefer explicit order if present
    def sort_key(item):
        idx, ev = item
        return (ev.get("_order", idx), idx)

    ordered.sort(key=sort_key)
    out: list[TimelineEvent] = []
    for order, (idx, ev) in enumerate(ordered):
        ts = ev.get("utc_time") or ev.get("timestamp") or ev.get("time")
        out.append(
            TimelineEvent(
                order=order,
                event_index=idx if "_index" not in ev else int(ev.get("_index", idx)),
                timestamp=str(ts) if ts else None,
                image=ev.get("image"),
                command_line=ev.get("command_line"),
                user=ev.get("user"),
                process_guid=ev.get("process_guid"),
                parent_process_guid=ev.get("parent_process_guid"),
                findings=finding_by_event.get(
                    idx if "_index" not in ev else int(ev.get("_index", idx)), []
                ),
            )
        )
    return out


def build_process_tree(events: list[dict]) -> list[ProcessNode]:
    by_guid: dict[str, dict] = {}
    for idx, ev in enumerate(events):
        guid = ev.get("process_guid")
        if not guid:
            continue
        by_guid[guid] = {**ev, "_index": ev.get("_index", idx)}

    children_map: dict[str, list[str]] = {}
    for guid, ev in by_guid.items():
        parent = ev.get("parent_process_guid")
        if parent:
            children_map.setdefault(parent, []).append(guid)

    roots = [
        g
        for g, ev in by_guid.items()
        if not ev.get("parent_process_guid") or ev.get("parent_process_guid") not in by_guid
    ]

    def make_node(guid: str, depth: int = 0) -> ProcessNode:
        ev = by_guid[guid]
        kids = []
        if depth < 8:
            for cg in children_map.get(guid, []):
                if cg in by_guid:
                    kids.append(make_node(cg, depth + 1))
        return ProcessNode(
            event_index=ev.get("_index"),
            guid=guid,
            image=ev.get("image"),
            command_line=ev.get("command_line"),
            user=ev.get("user"),
            children=kids,
        )

    return [make_node(r) for r in roots[:20]]


def build_attack_chain(mitre_ids: list[str], sequences: list[dict]) -> list[str]:
    chain: list[str] = []
    for s in sequences:
        title = s.get("type") or s.get("id")
        if title:
            chain.append(str(title))
    for mid in mitre_ids:
        if mid not in chain:
            chain.append(mid)
    return chain


def build_forensic_bundle(
    events: list[dict],
    multi_event: dict,
    mitre_ids: list[str],
    extracted_iocs: list[dict],
    finding_by_event: dict[int, list[str]] | None = None,
) -> ForensicBundle:
    tags = []
    if any("powershell" in str(e.get("image", "")).lower() for e in events):
        tags.append("powershell")
    if extracted_iocs:
        tags.append("network-iocs")
    if multi_event.get("sequences"):
        tags.append("multi-stage")
    if any("schtasks" in str(e.get("command_line", "")).lower() for e in events):
        tags.append("persistence")

    return ForensicBundle(
        timeline=build_timeline(events, finding_by_event),
        process_tree=build_process_tree(events),
        parent_child=list(multi_event.get("parent_child") or [])[:50],
        extracted_iocs=extracted_iocs,
        attack_chain=build_attack_chain(mitre_ids, multi_event.get("sequences") or []),
        case_tags=tags,
    )
