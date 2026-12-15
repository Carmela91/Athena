"""Explainability engine: attach evidence refs and deterministic narrative."""

from __future__ import annotations

from typing import Any

from athena.knowledge.evidence_store import EvidenceStore
from athena.models.contracts import (
    AnalysisResult,
    EvidenceRef,
    Finding,
    FindingKind,
    LLMNarrative,
    MitreMapping,
    RiskAssessment,
    RiskLevel,
)


class ExplainabilityEngine:
    """
    Builds findings + evidence graph BEFORE any LLM call.
    LLM may only decorate with language; it cannot invent MITRE IDs.
    """

    def __init__(self, store: EvidenceStore | None = None):
        self.store = store or EvidenceStore()

    def build_from_correlation(
        self,
        corr: dict[str, Any],
        events: list[dict],
        source_file: str | None = None,
        extracted_iocs: list[dict] | None = None,
        graph_insight: dict | None = None,
    ) -> tuple[list[Finding], list[MitreMapping], list[EvidenceRef], str]:
        findings: list[Finding] = []
        evidence: list[EvidenceRef] = []

        # Technique hits → evidence + findings
        for hit in corr.get("hits") or []:
            snip = hit.get("command_line") or hit.get("image") or ""
            if snip and len(str(snip)) > 240:
                snip = str(snip)[:240] + "…"
            ref = EvidenceRef(
                kind="log_event",
                event_index=hit.get("event_index"),
                field=hit.get("field"),
                matched_token=str(hit.get("matched_token") or ""),
                rule_id=hit.get("rule_id"),
                snippet=str(snip) if snip else None,
                source_file=source_file,
                confidence=float(hit.get("confidence") or 0.5),
                metadata={
                    "mitre": hit.get("mitre"),
                    "image": hit.get("image"),
                    "user": hit.get("user"),
                },
            )
            self.store.add(ref)
            evidence.append(ref)

        # Aggregate mitre mappings with evidence refs
        mitre_mappings: list[MitreMapping] = []
        for tech in corr.get("mitre_suggestions") or []:
            refs = [
                e.evidence_id
                for e in evidence
                if (e.metadata or {}).get("mitre") == tech.get("id")
                or e.rule_id
                in {ev.get("rule_id") for ev in (tech.get("evidence") or [])}
            ]
            # fallback: match by event indices in tech evidence
            if not refs:
                ev_idx = {ev.get("event_index") for ev in (tech.get("evidence") or [])}
                refs = [
                    e.evidence_id
                    for e in evidence
                    if e.event_index in ev_idx
                ]
            mapping = MitreMapping(
                technique_id=str(tech.get("id")),
                name=tech.get("name") or str(tech.get("id")),
                confidence=float(tech.get("confidence") or 0.5),
                severity=str(tech.get("severity") or "medium"),
                hit_count=int(tech.get("hit_count") or 0),
                evidence_refs=refs,
                description=tech.get("description") or "",
                tactic=(tech.get("tactics") or [None])[0]
                if isinstance(tech.get("tactics"), list)
                else tech.get("tactic"),
            )
            mitre_mappings.append(mapping)
            findings.append(
                Finding(
                    kind=FindingKind.TECHNIQUE,
                    title=f"{mapping.technique_id} — {mapping.name}",
                    description=mapping.description[:400],
                    severity=mapping.severity,
                    confidence=mapping.confidence,
                    mitre_ids=[mapping.technique_id],
                    evidence_refs=refs,
                    event_indices=[
                        e.event_index
                        for e in evidence
                        if e.evidence_id in refs and e.event_index is not None
                    ],
                    tags=["mitre", "detection"],
                )
            )

        multi = corr.get("multi_event") or {}
        for seq in multi.get("sequences") or []:
            seq_refs = []
            for idx in seq.get("event_indices") or []:
                ref = EvidenceRef(
                    kind="log_event",
                    event_index=idx,
                    snippet=self._event_snippet(events, idx),
                    source_file=source_file,
                    confidence=0.75,
                    metadata={"sequence": seq.get("id") or seq.get("type")},
                )
                self.store.add(ref)
                evidence.append(ref)
                seq_refs.append(ref.evidence_id)
            findings.append(
                Finding(
                    kind=FindingKind.SEQUENCE,
                    title=str(seq.get("type") or seq.get("id") or "Sequence"),
                    description=str(seq.get("description") or ""),
                    severity=str(seq.get("severity") or "high").lower(),
                    confidence=0.8,
                    mitre_ids=list(seq.get("mitre") or []),
                    evidence_refs=seq_refs,
                    event_indices=list(seq.get("event_indices") or []),
                    tags=["sequence", "attack-chain"],
                    metadata={"require_process_tree": seq.get("require_process_tree")},
                )
            )

        for beh in multi.get("behaviors") or []:
            beh_refs = []
            for idx in beh.get("event_indices") or []:
                ref = EvidenceRef(
                    kind="log_event",
                    event_index=idx,
                    snippet=self._event_snippet(events, idx),
                    source_file=source_file,
                    confidence=0.7,
                    metadata={"behavior": beh.get("id") or beh.get("type")},
                )
                self.store.add(ref)
                evidence.append(ref)
                beh_refs.append(ref.evidence_id)
            # also keep rule evidence if present
            for ev in beh.get("evidence") or []:
                ref = EvidenceRef(
                    kind="log_event",
                    event_index=ev.get("event_index"),
                    field=ev.get("field"),
                    matched_token=str(ev.get("matched_token") or ""),
                    rule_id=ev.get("rule_id"),
                    snippet=self._event_snippet(events, ev.get("event_index")),
                    source_file=source_file,
                    confidence=0.7,
                )
                self.store.add(ref)
                evidence.append(ref)
                beh_refs.append(ref.evidence_id)
            findings.append(
                Finding(
                    kind=FindingKind.BEHAVIOR,
                    title=str(beh.get("type") or beh.get("id") or "Behavior"),
                    description=str(beh.get("details") or ""),
                    severity=str(beh.get("severity") or "medium").lower(),
                    confidence=0.72,
                    mitre_ids=list(beh.get("mitre") or []),
                    evidence_refs=beh_refs,
                    event_indices=list(beh.get("event_indices") or []),
                    tags=["behavior", "lolbin" if "lolbin" in str(beh.get("type")).lower() else "pattern"],
                )
            )

        for ioc in extracted_iocs or []:
            ref = EvidenceRef(
                kind="ioc",
                event_index=ioc.get("event_index"),
                snippet=str(ioc.get("value")),
                source_file=source_file,
                confidence=float(ioc.get("confidence") or 0.6),
                metadata=ioc,
            )
            self.store.add(ref)
            evidence.append(ref)
            findings.append(
                Finding(
                    kind=FindingKind.IOC,
                    title=f"IOC {ioc.get('type')}: {ioc.get('value')}",
                    description=f"Extracted from event #{ioc.get('event_index')}",
                    severity="medium",
                    confidence=float(ioc.get("confidence") or 0.6),
                    iocs=[str(ioc.get("value"))],
                    evidence_refs=[ref.evidence_id],
                    event_indices=[ioc["event_index"]] if ioc.get("event_index") is not None else [],
                    tags=["ioc", str(ioc.get("type") or "unknown")],
                )
            )


        # Specialized detectors: SQLi / assembly / malware
        for h in corr.get("special_hits") or []:
            ref = EvidenceRef(
                kind="detector",
                event_index=h.get("event_index"),
                field=h.get("field"),
                matched_token=str(h.get("matched_token") or ""),
                rule_id=h.get("rule_id"),
                snippet=h.get("snippet"),
                source_file=source_file,
                confidence=float(h.get("confidence") or 0.5),
                metadata={
                    "detector": h.get("detector"),
                    "category": h.get("category"),
                    "mitre": h.get("mitre"),
                    **(h.get("metadata") or {}),
                },
            )
            self.store.add(ref)
            evidence.append(ref)
            cat = (h.get("category") or "").lower()
            det = (h.get("detector") or "").lower()
            if det == "sqli" or cat == "sql_injection":
                kind = FindingKind.SQLI
                tags = ["sqli", "exploit"] + list(h.get("tags") or [])
            elif det == "yara" or cat.startswith("yara"):
                kind = FindingKind.YARA
                tags = ["yara", "local"] + list(h.get("tags") or [])
            elif det == "hash_ioc" or cat == "hash_ioc_match":
                kind = FindingKind.HASH_IOC
                tags = ["hash", "ioc", "local-kg"] + list(h.get("tags") or [])
            elif det == "pe_triage" or cat == "pe_triage":
                kind = FindingKind.PE_TRIAGE
                tags = ["pe", "static", "triage"] + list(h.get("tags") or [])
            elif det == "ai_agent_abuse" or cat in {"ai_agent", "ai_network"}:
                kind = FindingKind.AI_AGENT
                tags = ["ai", "agent"] + list(h.get("tags") or [])
            elif cat in {"assembly_dotnet", "pe_static"} or "assembly" in det:
                kind = FindingKind.ASSEMBLY
                tags = ["assembly", "malware"] + list(h.get("tags") or [])
            else:
                kind = FindingKind.MALWARE
                tags = ["malware"] + list(h.get("tags") or [])
            findings.append(
                Finding(
                    kind=kind,
                    title=str(h.get("title") or h.get("rule_id") or "Special detection"),
                    description=str(h.get("snippet") or h.get("matched_token") or ""),
                    severity=str(h.get("severity") or "medium"),
                    confidence=float(h.get("confidence") or 0.5),
                    mitre_ids=[str(m).upper() for m in (h.get("mitre") or [])],
                    evidence_refs=[ref.evidence_id],
                    event_indices=[h["event_index"]] if h.get("event_index") is not None else [],
                    tags=list(dict.fromkeys(tags)),
                    metadata={
                        "detector": h.get("detector"),
                        "category": h.get("category"),
                        "rule_id": h.get("rule_id"),
                        **(h.get("metadata") or {}),
                    },
                )
            )

        # Graph path findings
        for path in (graph_insight or {}).get("paths") or []:
            if len(path) < 2:
                continue
            ref = EvidenceRef(
                kind="graph_path",
                graph_path=list(path),
                confidence=0.55,
                metadata={"path": path},
            )
            self.store.add(ref)
            evidence.append(ref)
            findings.append(
                Finding(
                    kind=FindingKind.GRAPH,
                    title="Knowledge graph path",
                    description=" → ".join(path),
                    severity="low",
                    confidence=0.55,
                    evidence_refs=[ref.evidence_id],
                    tags=["graph", "context"],
                )
            )

        summary = self.deterministic_summary(
            findings, mitre_mappings, corr.get("risk") or {}, extracted_iocs or []
        )
        return findings, mitre_mappings, evidence, summary

    @staticmethod
    def _event_snippet(events: list[dict], index: int | None) -> str | None:
        if index is None or index < 0 or index >= len(events):
            return None
        ev = events[index]
        cmd = ev.get("command_line") or ev.get("image") or ""
        text = str(cmd)
        return text[:240] + ("…" if len(text) > 240 else "")

    @staticmethod
    def deterministic_summary(
        findings: list[Finding],
        mappings: list[MitreMapping],
        risk: dict,
        iocs: list[dict],
    ) -> str:
        level = risk.get("level", "BASSO")
        score = risk.get("score", 0)
        techs = ", ".join(m.technique_id for m in mappings[:8]) or "nessuna"
        seq_n = sum(1 for f in findings if f.kind == FindingKind.SEQUENCE)
        beh_n = sum(1 for f in findings if f.kind == FindingKind.BEHAVIOR)
        return (
            f"Analisi deterministica: rischio {level} (score {score}). "
            f"Technique: {techs}. "
            f"Sequenze={seq_n}, comportamenti={beh_n}, SQLi={sum(1 for f in findings if getattr(f.kind, 'value', f.kind)=='sqli')}, malware/assembly={sum(1 for f in findings if getattr(f.kind, 'value', f.kind) in {'malware','assembly'})}, IOC estratti={len(iocs)}, "
            f"finding totali={len(findings)}. "
            f"Le conclusioni sotto sono ancorate a evidence_refs tracciabili."
        )

    def attach_llm(
        self,
        result: AnalysisResult,
        narrative: LLMNarrative,
    ) -> AnalysisResult:
        """Merge validated LLM narrative without overriding risk/mappings."""
        # Force risk commentary cannot change score
        result.explanation = narrative
        if narrative.summary:
            # keep deterministic summary first, append LLM
            result.summary = f"{result.summary}\n\n{narrative.summary}".strip()
        return result
