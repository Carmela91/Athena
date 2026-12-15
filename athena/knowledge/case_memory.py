"""Local CTI Memory — case fingerprints + cross-case similarity."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from athena.knowledge.graph import KnowledgeGraph
from athena.models.contracts import AnalysisResult

_HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _norm_set(values: list[Any] | set[Any] | None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for v in values or []:
        s = str(v).strip()
        if not s:
            continue
        key = s.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(s)
    return sorted(out, key=str.lower)


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    union = len(a | b)
    return inter / union if union else 0.0


def fingerprint_hash(fp: dict[str, Any]) -> str:
    payload = {
        "mitre_ids": fp.get("mitre_ids") or [],
        "ioc_hashes": fp.get("ioc_hashes") or [],
        "ioc_network": fp.get("ioc_network") or [],
        "sequence_types": fp.get("sequence_types") or [],
        "behavior_types": fp.get("behavior_types") or [],
        "attack_phases": fp.get("attack_phases") or [],
        "detectors": fp.get("detectors") or [],
        "leading_kind": fp.get("leading_kind"),
    }
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def build_case_fingerprint(result: AnalysisResult | dict[str, Any]) -> dict[str, Any]:
    if isinstance(result, AnalysisResult):
        data = result.model_dump(mode="json")
    else:
        data = result

    mitre: list[str] = []
    for m in data.get("mitre_mappings") or []:
        tid = m.get("technique_id") if isinstance(m, dict) else None
        if tid:
            mitre.append(str(tid).upper())
    for f in data.get("findings") or []:
        for t in (f.get("mitre_ids") if isinstance(f, dict) else []) or []:
            mitre.append(str(t).upper())
    for h in data.get("special_hits") or []:
        for t in h.get("mitre") or []:
            mitre.append(str(t).upper())

    ioc_hashes: list[str] = []
    ioc_network: list[str] = []
    ioc_other: list[str] = []
    for ioc in data.get("iocs") or []:
        t = str(ioc.get("type") or "").lower()
        v = str(ioc.get("value") or "").strip()
        if not v:
            continue
        if t in {"md5", "sha1", "sha256"} or _HASH_RE.match(v):
            ioc_hashes.append(v.lower())
        elif t in {"ip", "domain", "url"}:
            ioc_network.append(f"{t}:{v.lower()}")
        else:
            ioc_other.append(f"{t}:{v.lower()}")
    for h in data.get("special_hits") or []:
        if h.get("detector") == "hash_ioc":
            tok = str(h.get("matched_token") or "").lower()
            if tok:
                ioc_hashes.append(tok)

    multi = data.get("multi_event") or {}
    seq_types = [
        str(s.get("type") or s.get("id") or "")
        for s in (multi.get("sequences") or [])
        if (s.get("type") or s.get("id"))
    ]
    beh_types = [
        str(b.get("type") or b.get("id") or "")
        for b in (multi.get("behaviors") or [])
        if (b.get("type") or b.get("id"))
    ]

    dx = data.get("diagnosis") or {}
    hyps = dx.get("hypotheses") or []
    leading_kind = leading_title = leading_conf = None
    if hyps:
        lead_id = dx.get("leading_hypothesis_id")
        lead = next((h for h in hyps if h.get("hypothesis_id") == lead_id), hyps[0])
        leading_kind = lead.get("kind")
        leading_title = lead.get("title")
        leading_conf = lead.get("confidence")

    attack_phases: list[str] = []
    for h in hyps[:4]:
        attack_phases.extend(list(h.get("attack_phases") or []))
    for s in dx.get("storyboard") or []:
        if s.get("phase"):
            attack_phases.append(str(s.get("phase")))

    forensic = data.get("forensic") or {}
    detectors = sorted(
        {
            str(h.get("detector") or h.get("category") or "")
            for h in (data.get("special_hits") or [])
            if h.get("detector") or h.get("category")
        }
    )
    finding_kinds = sorted(
        {
            str(f.get("kind") if isinstance(f, dict) else "")
            for f in (data.get("findings") or [])
            if isinstance(f, dict) and f.get("kind")
        }
    )
    risk = data.get("risk") or {}
    source = data.get("source_file") or data.get("file") or ""
    source_name = Path(str(source)).name if source else ""

    fp = {
        "schema": "athena.case_fingerprint.v1",
        "mitre_ids": _norm_set(mitre),
        "ioc_hashes": _norm_set(ioc_hashes),
        "ioc_network": _norm_set(ioc_network),
        "ioc_other": _norm_set(ioc_other),
        "sequence_types": _norm_set(seq_types),
        "behavior_types": _norm_set(beh_types),
        "attack_phases": _norm_set(attack_phases),
        "case_tags": _norm_set(list(forensic.get("case_tags") or [])),
        "detectors": _norm_set(detectors),
        "finding_kinds": _norm_set(finding_kinds),
        "leading_kind": leading_kind,
        "leading_title": leading_title,
        "leading_confidence": leading_conf,
        "risk_score": risk.get("score"),
        "risk_level": str(risk["level"]) if risk.get("level") is not None else None,
        "events_parsed": data.get("events_parsed") or 0,
        "source_file": source_name,
        "request_id": data.get("request_id"),
    }
    fp["fingerprint_hash"] = fingerprint_hash(fp)
    return fp


def compare_fingerprints(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    sets = {
        "mitre": (
            set(x.lower() for x in (a.get("mitre_ids") or [])),
            set(x.lower() for x in (b.get("mitre_ids") or [])),
            0.28,
        ),
        "hashes": (
            set(x.lower() for x in (a.get("ioc_hashes") or [])),
            set(x.lower() for x in (b.get("ioc_hashes") or [])),
            0.30,
        ),
        "network_iocs": (
            set(x.lower() for x in (a.get("ioc_network") or [])),
            set(x.lower() for x in (b.get("ioc_network") or [])),
            0.14,
        ),
        "sequences": (
            set(x.lower() for x in (a.get("sequence_types") or [])),
            set(x.lower() for x in (b.get("sequence_types") or [])),
            0.14,
        ),
        "behaviors": (
            set(x.lower() for x in (a.get("behavior_types") or [])),
            set(x.lower() for x in (b.get("behavior_types") or [])),
            0.08,
        ),
        "phases": (
            set(x.lower() for x in (a.get("attack_phases") or [])),
            set(x.lower() for x in (b.get("attack_phases") or [])),
            0.06,
        ),
    }
    components: dict[str, Any] = {}
    shared: dict[str, list[str]] = {}
    score = 0.0
    weight_sum = 0.0
    for name, (sa, sb, w) in sets.items():
        j = _jaccard(sa, sb)
        components[name] = round(j, 4)
        shared[name] = sorted(sa & sb)[:20]
        if sa or sb:
            score += w * j
            weight_sum += w
    score = (score / weight_sum) if weight_sum else 0.0

    hash_inter = shared.get("hashes") or []
    exact_hash_match = bool(hash_inter)
    if exact_hash_match:
        score = min(1.0, score + 0.15 + 0.05 * min(3, len(hash_inter)))

    same_kind = bool(a.get("leading_kind") and a.get("leading_kind") == b.get("leading_kind"))
    if same_kind:
        score = min(1.0, score + 0.04)

    identical = bool(
        a.get("fingerprint_hash") and a.get("fingerprint_hash") == b.get("fingerprint_hash")
    )
    if identical:
        score = max(score, 0.99)

    reasons: list[str] = []
    if exact_hash_match:
        reasons.append("hash IOC in comune: " + ", ".join(hash_inter[:3]))
    if shared.get("mitre"):
        reasons.append("TTP comuni: " + ", ".join(shared["mitre"][:5]))
    if shared.get("network_iocs"):
        reasons.append("network IOC comuni: " + ", ".join(shared["network_iocs"][:3]))
    if shared.get("sequences"):
        reasons.append("sequenze comuni: " + ", ".join(shared["sequences"][:3]))
    if shared.get("behaviors"):
        reasons.append("behavior comuni: " + ", ".join(shared["behaviors"][:3]))
    if same_kind:
        reasons.append("stessa ipotesi guida kind=" + str(a.get("leading_kind")))
    if identical:
        reasons.append("fingerprint identico")

    return {
        "similarity": round(score, 4),
        "similarity_pct": int(round(score * 100)),
        "components": components,
        "shared": shared,
        "exact_hash_match": exact_hash_match,
        "same_leading_kind": same_kind,
        "identical_fingerprint": identical,
        "reasons": reasons,
    }


class CaseMemory:
    """Read/write investigative memory on KG nodes type=case."""

    NODE_TYPE = "case"

    def __init__(self, kg: KnowledgeGraph):
        self.kg = kg

    def _list_case_rows(self) -> list[dict[str, Any]]:
        rows = self.kg._conn.execute(
            "SELECT node_key, node_id, name, properties, created_at "
            "FROM nodes WHERE node_type=?",
            (self.NODE_TYPE,),
        ).fetchall()
        out = []
        for row in rows:
            props = json.loads(row["properties"] or "{}")
            out.append(
                {
                    "key": row["node_key"],
                    "case_id": row["node_id"],
                    "name": row["name"],
                    "properties": props,
                    "created_at": row["created_at"],
                    "fingerprint": props.get("fingerprint") or {},
                }
            )
        return out

    def list_cases(self, limit: int = 50) -> list[dict[str, Any]]:
        cases = self._list_case_rows()
        cases.sort(key=lambda c: str(c.get("created_at") or ""), reverse=True)
        compact = []
        for c in cases[:limit]:
            fp = c.get("fingerprint") or {}
            compact.append(
                {
                    "case_id": c.get("case_id"),
                    "name": c.get("name"),
                    "created_at": c.get("created_at"),
                    "source_file": fp.get("source_file"),
                    "leading_kind": fp.get("leading_kind"),
                    "leading_title": fp.get("leading_title"),
                    "risk_level": fp.get("risk_level"),
                    "risk_score": fp.get("risk_score"),
                    "mitre_ids": fp.get("mitre_ids") or [],
                    "ioc_hashes": fp.get("ioc_hashes") or [],
                    "fingerprint_hash": fp.get("fingerprint_hash"),
                    "events_parsed": fp.get("events_parsed"),
                }
            )
        return compact

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        node = self.kg.get_node(self.NODE_TYPE, case_id)
        if not node:
            return None
        props = node.get("properties") or {}
        return {
            "case_id": node.get("id"),
            "name": node.get("name"),
            "properties": props,
            "fingerprint": props.get("fingerprint") or {},
        }

    def remember(
        self,
        result: AnalysisResult | dict[str, Any],
        case_id: str | None = None,
        label: str | None = None,
        persist: bool = True,
    ) -> dict[str, Any]:
        fp = build_case_fingerprint(result)
        if isinstance(result, AnalysisResult):
            source = result.source_file or result.request_id or "case"
            req = result.request_id
            risk = result.risk.model_dump(mode="json") if result.risk else {}
            dx = result.diagnosis or {}
        else:
            source = (
                result.get("source_file")
                or result.get("file")
                or result.get("request_id")
                or "case"
            )
            req = result.get("request_id")
            risk = result.get("risk") or {}
            dx = result.get("diagnosis") or {}

        source_name = Path(str(source)).name if source else "case"
        cid = case_id or f"case-{fp['fingerprint_hash']}-{uuid4().hex[:6]}"
        name = label or f"{source_name} · {fp.get('leading_kind') or 'unknown'}"
        props = {
            "fingerprint": fp,
            "source_file": source_name,
            "request_id": req,
            "risk": risk,
            "leading_hypothesis_id": dx.get("leading_hypothesis_id"),
            "stored_at": _utcnow(),
            "label": name,
        }
        if persist:
            self.kg.upsert_node(self.NODE_TYPE, cid, name=name, properties=props)
            self._link_observables(cid, fp)
        return {
            "case_id": cid,
            "name": name,
            "fingerprint": fp,
            "persisted": persist,
            "stored_at": props["stored_at"],
        }

    def _link_observables(self, cid: str, fp: dict[str, Any]) -> None:
        for tid in (fp.get("mitre_ids") or [])[:12]:
            try:
                self.kg.add_edge(
                    self.NODE_TYPE,
                    cid,
                    "OBSERVED_TECHNIQUE",
                    "technique",
                    str(tid).upper(),
                    provenance="case_memory",
                )
            except Exception:
                pass
        for hv in (fp.get("ioc_hashes") or [])[:12]:
            try:
                ioc_id = f"sha256:{hv}" if len(hv) == 64 else f"hash:{hv}"
                self.kg.upsert_node(
                    "ioc",
                    ioc_id,
                    name=hv,
                    properties={"type": "hash", "value": hv, "source": "case_memory"},
                )
                self.kg.add_edge(
                    self.NODE_TYPE, cid, "OBSERVED_IOC", "ioc", ioc_id, provenance="case_memory"
                )
            except Exception:
                pass
        for net in (fp.get("ioc_network") or [])[:12]:
            try:
                self.kg.upsert_node(
                    "ioc",
                    net,
                    name=net,
                    properties={"type": "network", "value": net, "source": "case_memory"},
                )
                self.kg.add_edge(
                    self.NODE_TYPE, cid, "OBSERVED_IOC", "ioc", net, provenance="case_memory"
                )
            except Exception:
                pass

    def find_similar(
        self,
        result: AnalysisResult | dict[str, Any] | None = None,
        fingerprint: dict[str, Any] | None = None,
        case_id: str | None = None,
        top_k: int = 8,
        min_score: float = 0.18,
        exclude_case_id: str | None = None,
    ) -> list[dict[str, Any]]:
        if fingerprint is None:
            if result is not None:
                fingerprint = build_case_fingerprint(result)
            elif case_id:
                stored = self.get_case(case_id)
                if not stored:
                    return []
                fingerprint = stored.get("fingerprint") or {}
                exclude_case_id = exclude_case_id or case_id
            else:
                return []

        hits: list[dict[str, Any]] = []
        for c in self._list_case_rows():
            cid = c.get("case_id")
            if exclude_case_id and cid == exclude_case_id:
                continue
            fp_b = c.get("fingerprint") or {}
            if not fp_b:
                continue
            cmp = compare_fingerprints(fingerprint, fp_b)
            if cmp["similarity"] < min_score:
                continue
            hits.append(
                {
                    "case_id": cid,
                    "name": c.get("name"),
                    "created_at": c.get("created_at"),
                    "source_file": fp_b.get("source_file"),
                    "leading_kind": fp_b.get("leading_kind"),
                    "leading_title": fp_b.get("leading_title"),
                    "risk_level": fp_b.get("risk_level"),
                    "risk_score": fp_b.get("risk_score"),
                    "fingerprint_hash": fp_b.get("fingerprint_hash"),
                    "mitre_ids": fp_b.get("mitre_ids") or [],
                    "ioc_hashes": fp_b.get("ioc_hashes") or [],
                    **cmp,
                }
            )
        hits.sort(
            key=lambda h: (
                h.get("similarity", 0),
                1 if h.get("exact_hash_match") else 0,
                len((h.get("shared") or {}).get("mitre") or []),
            ),
            reverse=True,
        )
        return hits[:top_k]

    def remember_and_match(
        self,
        result: AnalysisResult | dict[str, Any],
        persist: bool = True,
        top_k: int = 5,
        min_score: float = 0.18,
    ) -> dict[str, Any]:
        fp = build_case_fingerprint(result)
        similar = self.find_similar(fingerprint=fp, top_k=top_k, min_score=min_score)
        stored = self.remember(result, persist=persist) if persist else None
        return {
            "fingerprint": fp,
            "similar_cases": similar,
            "stored_case": stored,
            "memory_size": len(self._list_case_rows()),
            "method": (
                "Local CTI Memory: Jaccard-weighted fingerprint over MITRE, hash/network IOC, "
                "sequences, behaviors, phases. Exact hash overlap boosted. No cloud TI."
            ),
        }

    def purge(self, case_id: str | None = None) -> int:
        if case_id:
            key = self.kg._key(self.NODE_TYPE, case_id)
            cur = self.kg._conn.execute("DELETE FROM nodes WHERE node_key=?", (key,))
            self.kg._conn.execute(
                "DELETE FROM edges WHERE src_key=? OR dst_key=?", (key, key)
            )
            self.kg._conn.commit()
            return int(cur.rowcount or 0)
        rows = self.kg._conn.execute(
            "SELECT node_key FROM nodes WHERE node_type=?", (self.NODE_TYPE,)
        ).fetchall()
        n = 0
        for row in rows:
            key = row["node_key"]
            self.kg._conn.execute("DELETE FROM nodes WHERE node_key=?", (key,))
            self.kg._conn.execute(
                "DELETE FROM edges WHERE src_key=? OR dst_key=?", (key, key)
            )
            n += 1
        self.kg._conn.commit()
        return n
