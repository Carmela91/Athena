"""Diff utilities for cases and what-if reports."""

from __future__ import annotations

from typing import Any


def _set(vals) -> set[str]:
    return {str(v).lower() for v in (vals or []) if v is not None and str(v).strip()}


def diff_cases(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    """Compare two case records or analysis/diagnosis blobs."""
    fa = a.get("fingerprint") or (a.get("diagnosis") or {}).get("case_fingerprint") or {}
    fb = b.get("fingerprint") or (b.get("diagnosis") or {}).get("case_fingerprint") or {}
    if not fa and a.get("diagnosis"):
        fa = (a.get("diagnosis") or {}).get("case_fingerprint") or {}
    if not fb and b.get("diagnosis"):
        fb = (b.get("diagnosis") or {}).get("case_fingerprint") or {}

    dims = {
        "mitre_ids": (_set(fa.get("mitre_ids")), _set(fb.get("mitre_ids"))),
        "ioc_hashes": (_set(fa.get("ioc_hashes")), _set(fb.get("ioc_hashes"))),
        "ioc_network": (_set(fa.get("ioc_network")), _set(fb.get("ioc_network"))),
        "sequence_types": (_set(fa.get("sequence_types")), _set(fb.get("sequence_types"))),
        "behavior_types": (_set(fa.get("behavior_types")), _set(fb.get("behavior_types"))),
        "attack_phases": (_set(fa.get("attack_phases")), _set(fb.get("attack_phases"))),
    }
    out_dims = {}
    for name, (sa, sb) in dims.items():
        out_dims[name] = {
            "only_a": sorted(sa - sb),
            "only_b": sorted(sb - sa),
            "shared": sorted(sa & sb),
            "jaccard": (len(sa & sb) / len(sa | sb)) if (sa or sb) else 0.0,
        }

    da = a.get("diagnosis") or {}
    db = b.get("diagnosis") or {}
    ha = (da.get("hypotheses") or [{}])
    hb = (db.get("hypotheses") or [{}])
    lead_a = next((h for h in ha if h.get("hypothesis_id") == da.get("leading_hypothesis_id")), ha[0] if ha else {})
    lead_b = next((h for h in hb if h.get("hypothesis_id") == db.get("leading_hypothesis_id")), hb[0] if hb else {})

    return {
        "case_a": a.get("case_id") or a.get("source_file"),
        "case_b": b.get("case_id") or b.get("source_file"),
        "status_a": a.get("status"),
        "status_b": b.get("status"),
        "leading_a": {"kind": lead_a.get("kind"), "title": lead_a.get("title"), "confidence": lead_a.get("confidence")},
        "leading_b": {"kind": lead_b.get("kind"), "title": lead_b.get("title"), "confidence": lead_b.get("confidence")},
        "same_leading_kind": (lead_a.get("kind") and lead_a.get("kind") == lead_b.get("kind")),
        "dimensions": out_dims,
        "summary": _summary_case_diff(out_dims, lead_a, lead_b),
    }


def _summary_case_diff(dims, lead_a, lead_b) -> str:
    shared_m = dims.get("mitre_ids", {}).get("shared") or []
    shared_h = dims.get("ioc_hashes", {}).get("shared") or []
    parts = []
    if lead_a.get("kind") == lead_b.get("kind"):
        parts.append(f"stessa leading kind={lead_a.get('kind')}")
    else:
        parts.append(f"leading diverse: {lead_a.get('kind')} vs {lead_b.get('kind')}")
    if shared_m:
        parts.append(f"TTP comuni: {', '.join(shared_m[:5])}")
    if shared_h:
        parts.append(f"hash comuni: {len(shared_h)}")
    return "; ".join(parts)


def diff_whatif_reports(w1: dict[str, Any], w2: dict[str, Any]) -> dict[str, Any]:
    """Compare two what-if reports (or history entries containing report)."""
    r1 = w1.get("report") if isinstance(w1.get("report"), dict) else w1
    r2 = w2.get("report") if isinstance(w2.get("report"), dict) else w2
    c1 = set(r1.get("drop_claim_ids") or [])
    c2 = set(r2.get("drop_claim_ids") or [])
    e1 = set(r1.get("drop_event_indices") or [])
    e2 = set(r2.get("drop_event_indices") or [])

    def conf(r):
        return r.get("after_leading_confidence")

    return {
        "drop_claims_only_1": sorted(c1 - c2),
        "drop_claims_only_2": sorted(c2 - c1),
        "drop_claims_shared": sorted(c1 & c2),
        "drop_events_only_1": sorted(e1 - e2),
        "drop_events_only_2": sorted(e2 - e1),
        "drop_events_shared": sorted(e1 & e2),
        "leader_flip_1": r1.get("leader_flipped"),
        "leader_flip_2": r2.get("leader_flipped"),
        "after_leading_1": r1.get("after_leading_title"),
        "after_leading_2": r2.get("after_leading_title"),
        "after_conf_1": conf(r1),
        "after_conf_2": conf(r2),
        "conf_delta": (
            round(float(conf(r2) or 0) - float(conf(r1) or 0), 4)
            if conf(r1) is not None and conf(r2) is not None
            else None
        ),
        "interpretation_1": r1.get("interpretation"),
        "interpretation_2": r2.get("interpretation"),
        "summary": (
            f"flip1={r1.get('leader_flipped')} flip2={r2.get('leader_flipped')}; "
            f"after1={r1.get('after_leading_title')}; after2={r2.get('after_leading_title')}"
        ),
    }
