"""Lightweight STIX 2.1 bundle export for DFIR case sharing (local only)."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from athena.models.contracts import AnalysisResult


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _id(obj_type: str) -> str:
    return f"{obj_type}--{uuid.uuid4()}"


def _as_dict(result: dict | AnalysisResult) -> dict:
    if isinstance(result, AnalysisResult):
        return result.to_legacy_dict()
    return result


def build_stix_bundle(analysis_result: dict | AnalysisResult, name: str | None = None) -> dict[str, Any]:
    """
    Build a minimal STIX 2.1 bundle from Athena analysis.

    Includes:
      - identity (Athena)
      - indicators (IOCs + hash matches)
      - attack-patterns (MITRE mappings)
      - observed-data (evidence snippets / event refs)
      - malware (optional labels from special hits)
      - relationships
      - report (case summary)
    """
    data = _as_dict(analysis_result)
    now = _utcnow()
    objects: list[dict[str, Any]] = []

    identity_id = _id("identity")
    objects.append(
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now,
            "modified": now,
            "name": "Athena Local DFIR",
            "identity_class": "system",
        }
    )

    # MITRE techniques as attack-pattern
    tech_ids: dict[str, str] = {}
    for m in data.get("mitre_suggestions") or data.get("mitre_mappings") or []:
        if isinstance(m, dict):
            tid = (m.get("id") or m.get("technique_id") or "").upper()
            tname = m.get("name") or tid
            conf = m.get("confidence")
        else:
            continue
        if not tid:
            continue
        ap_id = _id("attack-pattern")
        tech_ids[tid] = ap_id
        objects.append(
            {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": ap_id,
                "created": now,
                "modified": now,
                "name": f"{tid} — {tname}",
                "description": (m.get("description") or "")[:500],
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": tid,
                        "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}",
                    }
                ],
                "confidence": int(round(float(conf or 0.5) * 100)),
            }
        )

    # IOC indicators
    indicator_ids: list[str] = []
    iocs = list(data.get("iocs") or [])
    # also from special hash hits / findings
    for h in data.get("special_hits") or []:
        if h.get("detector") == "hash_ioc":
            meta = h.get("metadata") or {}
            iocs.append(
                {
                    "type": meta.get("hash_type") or "sha256",
                    "value": meta.get("hash_value") or h.get("matched_token"),
                    "confidence": h.get("confidence"),
                    "tags": h.get("tags") or ["hash-match"],
                }
            )

    seen_ind = set()
    for ioc in iocs:
        t = (ioc.get("type") or "unknown").lower()
        v = str(ioc.get("value") or "").strip()
        if not v:
            continue
        key = (t, v.lower())
        if key in seen_ind:
            continue
        seen_ind.add(key)
        pattern = _stix_pattern(t, v)
        if not pattern:
            continue
        ind_id = _id("indicator")
        indicator_ids.append(ind_id)
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": now,
                "modified": now,
                "name": f"IOC {t}:{v}",
                "description": f"Athena extracted/matched IOC ({t})",
                "indicator_types": ["malicious-activity"] if t in {"md5", "sha1", "sha256"} else ["anomalous-activity"],
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": now,
                "confidence": int(round(float(ioc.get("confidence") or 0.6) * 100)),
                "labels": list(ioc.get("tags") or [])[:10],
            }
        )
        # relate indicator -> attack-pattern when technique list present on analysis
        for tid, ap_id in list(tech_ids.items())[:8]:
            objects.append(
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": _id("relationship"),
                    "created": now,
                    "modified": now,
                    "relationship_type": "indicates",
                    "source_ref": ind_id,
                    "target_ref": ap_id,
                }
            )

    # Evidence as observed-data (capped)
    obs_ids = []
    for ev in (data.get("evidence") or [])[:40]:
        obs_id = _id("observed-data")
        obs_ids.append(obs_id)
        objects.append(
            {
                "type": "observed-data",
                "spec_version": "2.1",
                "id": obs_id,
                "created": now,
                "modified": now,
                "first_observed": now,
                "last_observed": now,
                "number_observed": 1,
                "object_refs": [],  # lightweight: keep custom extensions below
                "x_athena_evidence": {
                    "evidence_id": ev.get("evidence_id"),
                    "kind": ev.get("kind"),
                    "event_index": ev.get("event_index"),
                    "field": ev.get("field"),
                    "matched_token": ev.get("matched_token"),
                    "rule_id": ev.get("rule_id"),
                    "snippet": (ev.get("snippet") or "")[:300],
                    "confidence": ev.get("confidence"),
                },
            }
        )

    # Findings as note objects
    for f in (data.get("findings") or [])[:50]:
        kind = f.get("kind") if isinstance(f, dict) else getattr(f, "kind", None)
        kind_s = kind.value if hasattr(kind, "value") else str(kind or "finding")
        title = f.get("title") if isinstance(f, dict) else getattr(f, "title", "")
        desc = f.get("description") if isinstance(f, dict) else getattr(f, "description", "")
        conf = f.get("confidence") if isinstance(f, dict) else getattr(f, "confidence", 0.5)
        objects.append(
            {
                "type": "note",
                "spec_version": "2.1",
                "id": _id("note"),
                "created": now,
                "modified": now,
                "abstract": f"[{kind_s}] {title}",
                "content": (desc or title or "")[:1000],
                "authors": ["Athena"],
                "object_refs": obs_ids[:5] + indicator_ids[:5],
                "confidence": int(round(float(conf or 0.5) * 100)),
            }
        )

    dx = data.get("diagnosis") or {}
    for h in (dx.get("hypotheses") or [])[:8]:
        objects.append({
            "type": "note",
            "spec_version": "2.1",
            "id": _id("note"),
            "created": now,
            "modified": now,
            "abstract": f"[hypothesis rank={h.get('rank')}] {h.get('title')}",
            "content": (
                f"kind={h.get('kind')} conf={h.get('confidence')}\n"
                f"{h.get('narrative') or ''}\n"
                f"support={h.get('support_score')} contradict={h.get('contradict_score')}"
            )[:1500],
            "authors": ["Athena-DDE"],
            "labels": ["hypothesis", str(h.get("kind") or "")],
            "confidence": int(round(float(h.get("confidence") or 0) * 100)),
            "object_refs": indicator_ids[:5] + obs_ids[:5],
        })
    risk = data.get("risk") or {}
    report_id = _id("report")
    objects.append(
        {
            "type": "report",
            "spec_version": "2.1",
            "id": report_id,
            "created": now,
            "modified": now,
            "name": name
            or f"Athena DFIR case — {data.get('file') or data.get('source_file') or 'analysis'}",
            "description": data.get("summary") or "",
            "published": now,
            "object_refs": [o["id"] for o in objects if o["type"] != "identity"][:200],
            "labels": ["athena", "dfir", "local"],
            "confidence": int(risk.get("score") or 0),
            "x_athena_risk": {
                "level": risk.get("level"),
                "score": risk.get("score"),
                "breakdown": risk.get("breakdown") or [],
            },
            "x_athena_source_file": data.get("file") or data.get("source_file"),
            "x_athena_request_id": data.get("request_id"),
            "x_athena_diagnosis": (data.get("diagnosis") or {}),
            "created_by_ref": identity_id,
        }
    )

    return {
        "type": "bundle",
        "id": _id("bundle"),
        "spec_version": "2.1",
        "objects": objects,
    }


def _stix_pattern(ioc_type: str, value: str) -> str | None:
    v = value.replace("\\", "\\\\").replace("'", "\\'")
    t = ioc_type.lower()
    if t == "sha256":
        return f"[file:hashes.'SHA-256' = '{v}']"
    if t == "sha1":
        return f"[file:hashes.'SHA-1' = '{v}']"
    if t == "md5":
        return f"[file:hashes.MD5 = '{v}']"
    if t == "ip":
        return f"[ipv4-addr:value = '{v}']"
    if t == "domain":
        return f"[domain-name:value = '{v}']"
    if t == "url":
        return f"[url:value = '{v}']"
    if t == "email":
        return f"[email-addr:value = '{v}']"
    return f"[x-athena-ioc:value = '{v}']"


def export_stix_bundle(
    analysis_result: dict | AnalysisResult,
    output_path: str | Path,
    name: str | None = None,
) -> dict[str, Any]:
    bundle = build_stix_bundle(analysis_result, name=name)
    path = Path(output_path)
    path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")
    return {
        "path": str(path),
        "objects": len(bundle.get("objects") or []),
        "bundle_id": bundle.get("id"),
    }
