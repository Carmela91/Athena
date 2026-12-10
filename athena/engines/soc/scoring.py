"""Weighted risk scoring from technique hits, sequences and behaviors."""

from __future__ import annotations

from typing import Any


SEVERITY_MULTIPLIER = {
    "low": 0.7,
    "medium": 1.0,
    "high": 1.35,
    "critical": 1.7,
}

LEVEL_THRESHOLDS = (
    (70, "ALTO"),
    (35, "MEDIO"),
    (0, "BASSO"),
)


def _sev_mult(severity: str | None) -> float:
    return SEVERITY_MULTIPLIER.get((severity or "medium").lower(), 1.0)


def score_analysis(
    technique_summaries: list[dict[str, Any]],
    sequences: list[dict[str, Any]],
    behaviors: list[dict[str, Any]],
    suppressed_hits: int = 0,
    special_hits: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Compute a 0-100 risk score with transparent breakdown.

    Weights:
      - technique: rule weight * severity multiplier * max confidence
      - sequence: sequence weight * severity multiplier
      - behavior: behavior weight * severity multiplier
      - LOLBin chain and persistence get full behavior weight (already in YAML)
    """
    breakdown: list[dict[str, Any]] = []
    raw = 0.0

    for tech in technique_summaries:
        weight = float(tech.get("weight") or 12)
        conf = float(tech.get("confidence") or 0.5)
        contrib = weight * _sev_mult(tech.get("severity")) * conf
        raw += contrib
        breakdown.append(
            {
                "component": "technique",
                "id": tech.get("id"),
                "mitre": tech.get("id"),
                "contribution": round(contrib, 2),
                "severity": tech.get("severity"),
                "confidence": conf,
            }
        )

    for seq in sequences:
        weight = float(seq.get("weight") or 20)
        contrib = weight * _sev_mult(seq.get("severity"))
        raw += contrib
        breakdown.append(
            {
                "component": "sequence",
                "id": seq.get("id"),
                "contribution": round(contrib, 2),
                "severity": seq.get("severity"),
            }
        )

    for beh in behaviors:
        weight = float(beh.get("weight") or 18)
        contrib = weight * _sev_mult(beh.get("severity"))
        # mild bonus already encoded via severity for LOLBin / persistence
        raw += contrib
        breakdown.append(
            {
                "component": "behavior",
                "id": beh.get("id") or beh.get("type"),
                "contribution": round(contrib, 2),
                "severity": beh.get("severity"),
            }
        )

    
    for h in special_hits or []:
        weight = float(h.get("weight") or 12)
        conf = float(h.get("confidence") or 0.5)
        sev = h.get("severity") or "medium"
        contrib = weight * _sev_mult(sev) * conf
        # mild extra for critical categories
        cat = (h.get("category") or "").lower()
        if cat in {"sql_injection", "shellcode", "pe_static", "yara", "yara_packers", "yara_payload", "yara_dotnet", "yara_sqli", "yara_credaccess", "hash_ioc_match"} and sev in {"high", "critical"}:
            contrib *= 1.05
        raw += contrib
        breakdown.append(
            {
                "component": "special_detector",
                "id": h.get("rule_id"),
                "detector": h.get("detector"),
                "contribution": round(contrib, 2),
                "severity": sev,
                "confidence": conf,
                "category": h.get("category"),
            }
        )

    # Small dampener when allowlist suppressed noisy hits (context baseline)
    if suppressed_hits:
        damp = min(10.0, suppressed_hits * 1.5)
        raw = max(0.0, raw - damp)
        breakdown.append(
            {
                "component": "allowlist_dampener",
                "id": "suppressed_hits",
                "contribution": round(-damp, 2),
                "suppressed_hits": suppressed_hits,
            }
        )

    score = int(min(100, round(raw)))
    level = "BASSO"
    for threshold, name in LEVEL_THRESHOLDS:
        if score >= threshold:
            level = name
            break

    return {
        "score": score,
        "level": level,
        "raw_score": round(raw, 2),
        "breakdown": breakdown,
    }
