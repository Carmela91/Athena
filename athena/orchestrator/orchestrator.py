"""Orchestrator: typed contracts, KG, explainability, structured LLM."""

from __future__ import annotations

from pathlib import Path

from athena.engines.soc.correlation import CorrelationEngine
from athena.engines.soc.forensics import build_forensic_bundle, extract_iocs_from_events
from athena.engines.soc.parsers.multi_source import MultiSourceParser
from athena.engines.soc.sysmon_parser import SysmonParser
from athena.explainability.engine import ExplainabilityEngine
from athena.knowledge.evidence_store import EvidenceStore
from athena.knowledge.graph import KnowledgeGraph
from athena.hypotheses.engine import DifferentialDiagnosisEngine
from athena.llm.ollama_client import OllamaClient
from athena.models.contracts import (
    AnalysisRequest,
    AnalysisResult,
    GraphInsight,
    Intent,
    RiskAssessment,
    RiskLevel,
)


class Orchestrator:
    def __init__(self, mitre_path: str | None = None, db_path: str | None = None):
        self.kg = KnowledgeGraph(db_path=db_path)
        mitre = mitre_path or "enterprise-attack.json"
        try:
            import os
            skip = os.environ.get("ATHENA_SKIP_MITRE", "").lower() in {"1", "true", "yes"}
            if (not skip) and Path(mitre).exists():
                self.kg.load_mitre(mitre)
        except Exception:
            # keep seed graph usable even without MITRE file
            pass

        try:
            if hasattr(self.kg, "load_local_hash_iocs"):
                self.kg.load_local_hash_iocs()
        except Exception:
            pass

        self.correlator = CorrelationEngine(self.kg)
        # Register detection rules into KG for DETECTS edges
        try:
            for rule in self.correlator.rules:
                self.kg.add_detection_rule(
                    rule.get("id") or "unknown",
                    rule.get("title") or rule.get("id") or "rule",
                    [rule["mitre"]] if rule.get("mitre") else [],
                    rule_type="athena-yaml",
                )
        except Exception:
            pass

        self.evidence_store = EvidenceStore()
        self.explainability = ExplainabilityEngine(self.evidence_store)
        self.llm = OllamaClient()
        # MultiSourceParser covers Sysmon + Windows Security + DNS JSON
        self.parser = MultiSourceParser()
        self.sysmon_parser = SysmonParser()

    def handle(self, intent, **kwargs):
        """Legacy string intent API → typed pipeline."""
        if intent in ("investigate", Intent.INVESTIGATE, Intent.INVESTIGATE.value):
            req = AnalysisRequest(
                intent=Intent.INVESTIGATE,
                raw_input=kwargs.get("ioc"),
                options=kwargs,
            )
            return self.run(req).to_legacy_dict()

        if intent in ("analyze", Intent.ANALYZE_LOGS, Intent.ANALYZE_LOGS.value):
            req = AnalysisRequest(
                intent=Intent.ANALYZE_LOGS,
                raw_input=kwargs.get("file"),
                options=kwargs,
            )
            return self.run(req).to_legacy_dict()

        return {"error": "intent non gestito", "status": "error"}

    def run(self, request: AnalysisRequest) -> AnalysisResult:
        if request.intent == Intent.INVESTIGATE:
            return self._investigate(request)
        if request.intent == Intent.ANALYZE_LOGS:
            return self._analyze(request)
        return AnalysisResult(
            status="error",
            request_id=request.request_id,
            intent=str(request.intent),
            error="intent non gestito",
        )

    def _investigate(self, request: AnalysisRequest) -> AnalysisResult:
        ioc = request.raw_input
        if not ioc:
            return AnalysisResult(
                status="error",
                request_id=request.request_id,
                intent=Intent.INVESTIGATE.value,
                error="manca ioc",
            )

        if str(ioc).upper().startswith("T"):
            tech = self.kg.get_technique(str(ioc))
            insight = self.kg.insights_for_techniques([str(ioc).upper()])
            if tech:
                return AnalysisResult(
                    status="ok",
                    request_id=request.request_id,
                    intent=Intent.INVESTIGATE.value,
                    summary=f"Technique {tech.get('id')}: {tech.get('name')}",
                    mitre_mappings=[],
                    graph=GraphInsight(**{
                        k: insight[k]
                        for k in (
                            "paths",
                            "related_techniques",
                            "related_iocs",
                            "detection_rules",
                            "node_count",
                            "edge_count",
                        )
                        if k in insight
                    }),
                    sample_events=[tech],
                )

        # IOC investigate via KG
        node = None
        for t in ("ip", "domain", "sha256", "md5", "url", "email"):
            node = self.kg.get_node("ioc", f"{t}:{str(ioc).lower()}")
            if node:
                break
        self.kg.add_ioc("unknown", str(ioc), confidence=0.4, source="investigate")
        return AnalysisResult(
            status="ok",
            request_id=request.request_id,
            intent=Intent.INVESTIGATE.value,
            summary=f"Investigazione IOC/oggetto: {ioc}",
            iocs=[{"type": "unknown", "value": str(ioc)}],
            graph=GraphInsight(**self.kg.stats()),
        )

    def _analyze(self, request: AnalysisRequest) -> AnalysisResult:
        file_path = request.raw_input
        if not file_path:
            return AnalysisResult(
                status="error",
                request_id=request.request_id,
                intent=Intent.ANALYZE_LOGS.value,
                error="manca file",
            )

        events = self.parser.parse(file_path)
        if events and all(isinstance(e, dict) and "error" in e for e in events):
            return AnalysisResult(
                status="error",
                request_id=request.request_id,
                intent=Intent.ANALYZE_LOGS.value,
                source_file=file_path,
                error=str(events[0].get("error")),
            )

        clean_events = [e for e in events if isinstance(e, dict) and "error" not in e]

        opts = request.options or {}
        enable_special = bool(opts.get("enable_special", True))
        enable_yara = bool(opts.get("enable_yara", True))
        enable_hash_ioc = bool(opts.get("enable_hash_ioc", True))
        enable_diagnosis = bool(opts.get("enable_diagnosis", True))

        # 1) deterministic correlation (Control Panel toggles)
        corr = self.correlator.analyze(
            clean_events,
            enable_special=enable_special,
            enable_yara=enable_yara,
            enable_hash_ioc=enable_hash_ioc,
        )
        risk_raw = corr.get("risk") or {}
        level = str(risk_raw.get("level") or "BASSO").upper()
        if level not in {e.value for e in RiskLevel}:
            level = "BASSO"
        risk = RiskAssessment(
            score=int(risk_raw.get("score") or 0),
            level=RiskLevel(level),
            raw_score=float(risk_raw.get("raw_score") or risk_raw.get("score") or 0),
            breakdown=list(risk_raw.get("breakdown") or []),
        )

        # 2) IOC extraction + KG enrichment
        extracted_iocs = extract_iocs_from_events(clean_events)
        tech_ids = [t.get("id") for t in corr.get("mitre_suggestions") or [] if t.get("id")]
        for ioc in extracted_iocs:
            links = [("ASSOCIATED_WITH", "technique", tid) for tid in tech_ids[:5]]
            self.kg.add_ioc(
                ioc["type"],
                ioc["value"],
                confidence=float(ioc.get("confidence") or 0.6),
                source=Path(file_path).name,
                links=links,
            )

        for hit in corr.get("hits") or []:
            if hit.get("mitre") is not None and hit.get("event_index") is not None:
                self.kg.link_log_event(
                    int(hit["event_index"]),
                    str(file_path),
                    technique_ids=[str(hit["mitre"])],
                    properties={
                        "rule_id": hit.get("rule_id"),
                        "field": hit.get("field"),
                        "token": hit.get("matched_token"),
                    },
                )

        graph_raw = self.kg.insights_for_techniques(tech_ids)
        graph = GraphInsight(
            paths=graph_raw.get("paths") or [],
            related_techniques=graph_raw.get("related_techniques") or [],
            related_iocs=graph_raw.get("related_iocs") or [],
            detection_rules=graph_raw.get("detection_rules") or [],
            node_count=graph_raw.get("node_count") or 0,
            edge_count=graph_raw.get("edge_count") or 0,
        )

        # 3) explainability BEFORE llm
        self.evidence_store = EvidenceStore()
        self.explainability = ExplainabilityEngine(self.evidence_store)
        findings, mappings, evidence, det_summary = self.explainability.build_from_correlation(
            corr,
            clean_events,
            source_file=str(file_path),
            extracted_iocs=extracted_iocs,
            graph_insight=graph_raw,
        )

        finding_by_event: dict[int, list[str]] = {}
        for f in findings:
            for idx in f.event_indices:
                finding_by_event.setdefault(idx, []).append(f.finding_id)

        forensic = build_forensic_bundle(
            clean_events,
            corr.get("multi_event") or {},
            tech_ids,
            extracted_iocs,
            finding_by_event,
        )

        result = AnalysisResult(
            status="ok",
            request_id=request.request_id,
            intent=Intent.ANALYZE_LOGS.value,
            source_file=str(file_path),
            summary=det_summary,
            events_parsed=len(clean_events),
            sample_events=clean_events[:5],
            findings=findings,
            mitre_mappings=mappings,
            iocs=extracted_iocs,
            evidence=evidence,
            risk=risk,
            graph=graph,
            forensic=forensic,
            hits=corr.get("hits") or [],
            special_hits=corr.get("special_hits") or [],
            multi_event=corr.get("multi_event") or {},
            rules_meta=corr.get("rules_meta") or {},
            suppressed_hits=corr.get("suppressed_hits") or [],
        )

        # 3b) Differential diagnosis (optional via Control Panel)
        if enable_diagnosis:
            try:
                dx = DifferentialDiagnosisEngine().diagnose(result)
                result.diagnosis = dx.model_dump(mode="json")
            except Exception:
                result.diagnosis = None
        else:
            result.diagnosis = None

        # 3c) Local CTI Memory — match similar past cases, then remember current
        enable_memory = bool(opts.get("enable_memory", True))
        persist_memory = bool(opts.get("persist_memory", True))
        if enable_memory:
            try:
                from athena.knowledge.case_memory import CaseMemory

                mem = CaseMemory(self.kg)
                mem_report = mem.remember_and_match(
                    result,
                    persist=persist_memory,
                    top_k=int(opts.get("memory_top_k", 5) or 5),
                    min_score=float(opts.get("memory_min_score", 0.18) or 0.18),
                )
                # Attach onto diagnosis dict for UI/CLI/report (backward compatible)
                if result.diagnosis is None:
                    result.diagnosis = {}
                if isinstance(result.diagnosis, dict):
                    result.diagnosis["case_fingerprint"] = mem_report.get("fingerprint")
                    result.diagnosis["similar_cases"] = mem_report.get("similar_cases") or []
                    result.diagnosis["stored_case"] = mem_report.get("stored_case")
                    result.diagnosis["case_memory"] = {
                        "memory_size": mem_report.get("memory_size"),
                        "method": mem_report.get("method"),
                        "persisted": persist_memory,
                    }
                    # Surface top similar in investigator priorities
                    sims = result.diagnosis.get("similar_cases") or []
                    prios = list(result.diagnosis.get("investigator_priorities") or [])
                    for s in sims[:2]:
                        prios.append(
                            "Case similarity {pct}% con {name} ({cid}) — {why}".format(
                                pct=s.get("similarity_pct"),
                                name=s.get("name") or s.get("source_file"),
                                cid=s.get("case_id"),
                                why="; ".join((s.get("reasons") or [])[:2]) or "pattern match",
                            )
                        )
                    result.diagnosis["investigator_priorities"] = prios[:14]
            except Exception:
                # Memory must never break the analysis pipeline
                pass

        # 4) LLM last — structured + validated, cannot override risk/mitre
        import os
        enable_llm = bool(opts.get("enable_llm", True))
        if os.environ.get("ATHENA_OFFLINE_LLM", "").lower() in {"1", "true", "yes"}:
            enable_llm = False
        if enable_llm:
            narrative = self.llm.explain_structured(result)
            result = self.explainability.attach_llm(result, narrative)
        return result

