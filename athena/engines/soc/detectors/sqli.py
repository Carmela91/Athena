"""SQL injection detection on log/command/URL fields (heuristic, evidence-rich)."""

from __future__ import annotations

import re
from typing import Any


class SqliDetector:
    """
    Detect classic/modern SQLi payloads in telemetry text fields.

    Not a WAF replacement: designed for DFIR/SOC correlation on logs,
    Sysmon command lines, proxy/web fields, and DB client tools.
    """

    version = "1.0"
    SCAN_FIELDS = (
        "command_line",
        "image",
        "query",
        "url",
        "request",
        "cs_uri_query",
        "cs-uri-query",
        "http_query",
        "message",
        "CommandLine",
        "Query",
        "Url",
    )

    # (rule_id, title, severity, confidence, weight, mitre, pattern, flags)
    PATTERNS: list[tuple] = [
        (
            "sqli-union-select",
            "UNION-based SQL injection",
            "high",
            0.9,
            28,
            ["T1190"],
            r"(?i)\bunion\b\s+(?:all\s+)?\bselect\b",
            0,
        ),
        (
            "sqli-boolean-true",
            "Boolean tautology SQLi",
            "high",
            0.82,
            24,
            ["T1190"],
            r"(?i)('\"|\b)\s*or\s+((\d+)\s*=\s*\3|true|['\"]?1['\"]?\s*=\s*['\"]?1)",
            0,
        ),
        (
            "sqli-comment-bypass",
            "SQL comment auth bypass",
            "high",
            0.8,
            22,
            ["T1190"],
            r"(?i)('|\")\s*or\s+.+(--|#|/\*)",
            0,
        ),
        (
            "sqli-time-based",
            "Time-based blind SQLi",
            "high",
            0.88,
            26,
            ["T1190"],
            r"(?i)\b(sleep|benchmark)\s*\(|waitfor\s+delay\b|pg_sleep\s*\(",
            0,
        ),
        (
            "sqli-error-based",
            "Error-based SQLi primitives",
            "high",
            0.84,
            24,
            ["T1190"],
            r"(?i)\b(extractvalue|updatexml|floor\s*\(\s*rand|exp\s*\(\s*~)\b",
            0,
        ),
        (
            "sqli-stacked-xp",
            "Stacked query / xp_cmdshell",
            "critical",
            0.92,
            34,
            ["T1190", "T1059"],
            r"(?i)(;\s*(drop|exec|execute|insert|update|delete)\b)|\bxp_cmdshell\b|\bsp_executesql\b",
            0,
        ),
        (
            "sqli-schema-recon",
            "DB schema reconnaissance",
            "medium",
            0.78,
            18,
            ["T1190", "T1082"],
            r"(?i)\b(information_schema|sysobjects|sys\.tables|pg_catalog|sqlite_master)\b",
            0,
        ),
        (
            "sqli-file-ops",
            "SQL file read/write primitives",
            "high",
            0.86,
            26,
            ["T1190", "T1005"],
            r"(?i)\b(load_file\s*\(|into\s+(out|dump)file\b|bulk\s+insert\b)",
            0,
        ),
        (
            "sqli-encoded",
            "Encoded / obfuscated SQLi markers",
            "medium",
            0.7,
            16,
            ["T1190", "T1027"],
            r"(?i)(%27|%22|%3b|%2d%2d|0x[0-9a-f]{8,}|char\s*\(\s*\d+)",
            0,
        ),
        (
            "sqli-nosql-ish",
            "NoSQL / JSON injection hints",
            "medium",
            0.72,
            17,
            ["T1190"],
            r"(?i)(\$where|\$gt|\$ne)\b|this\.password",
            0,
        ),
    ]

    def __init__(self):
        self._compiled = [
            (rid, title, sev, conf, weight, mitre, re.compile(pat))
            for rid, title, sev, conf, weight, mitre, pat, _ in self.PATTERNS
        ]

    def scan_events(self, events: list[dict]) -> list[dict[str, Any]]:
        hits: list[dict[str, Any]] = []
        for ev in events:
            idx = ev.get("_index")
            if idx is None:
                continue
            for field in self.SCAN_FIELDS:
                value = ev.get(field)
                if not value:
                    continue
                text = str(value)
                if len(text) < 4:
                    continue
                for rid, title, sev, conf, weight, mitre, cre in self._compiled:
                    m = cre.search(text)
                    if not m:
                        continue
                    token = m.group(0)
                    if len(token) > 80:
                        token = token[:80] + "…"
                    # boost confidence if multiple sqli markers in same string
                    extra = sum(1 for *_, c2 in self._compiled if c2.search(text)) - 1
                    adj_conf = min(0.98, conf + max(0, extra) * 0.03)
                    hits.append(
                        {
                            "detector": "sqli",
                            "rule_id": rid,
                            "title": title,
                            "severity": sev,
                            "confidence": round(adj_conf, 3),
                            "weight": weight,
                            "mitre": list(mitre),
                            "event_index": idx,
                            "field": field,
                            "matched_token": token,
                            "snippet": text[:240] + ("…" if len(text) > 240 else ""),
                            "category": "sql_injection",
                            "tags": ["sqli", "web", "exploit"],
                        }
                    )
        return self._dedupe(hits)

    @staticmethod
    def _dedupe(hits: list[dict]) -> list[dict]:
        seen = set()
        out = []
        for h in hits:
            key = (h["rule_id"], h["event_index"], h["field"], h["matched_token"])
            if key in seen:
                continue
            seen.add(key)
            out.append(h)
        return out
