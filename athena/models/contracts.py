"""Typed contracts for Athena analysis pipeline (SAD §4.2)."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional
from uuid import uuid4

from pydantic import BaseModel, Field


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid4().hex[:12]}"


class Intent(str, Enum):
    ANALYZE_LOGS = "analyze"
    INVESTIGATE = "investigate"
    MITRE_LOOKUP = "mitre"
    DIAGNOSE = "diagnose"


class RiskLevel(str, Enum):
    BASSO = "BASSO"
    MEDIO = "MEDIO"
    ALTO = "ALTO"
    CRITICO = "CRITICO"


class FindingKind(str, Enum):
    TECHNIQUE = "technique"
    SEQUENCE = "sequence"
    BEHAVIOR = "behavior"
    IOC = "ioc"
    GRAPH = "graph"
    FORENSIC = "forensic"
    SQLI = "sqli"
    MALWARE = "malware"
    ASSEMBLY = "assembly"
    YARA = "yara"
    HASH_IOC = "hash_ioc"
    PE_TRIAGE = "pe_triage"
    AI_AGENT = "ai_agent"


class EvidenceRef(BaseModel):
    """Traceable pointer to raw evidence (log, rule, graph path)."""

    evidence_id: str = Field(default_factory=lambda: _new_id("ev"))
    kind: str = "log_event"  # log_event | rule | graph_path | ioc | note
    event_index: Optional[int] = None
    field: Optional[str] = None
    matched_token: Optional[str] = None
    rule_id: Optional[str] = None
    snippet: Optional[str] = None
    graph_path: list[str] = Field(default_factory=list)
    source_file: Optional[str] = None
    confidence: float = 0.5
    metadata: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    finding_id: str = Field(default_factory=lambda: _new_id("fnd"))
    kind: FindingKind
    title: str
    description: str = ""
    severity: str = "medium"
    confidence: float = 0.5
    mitre_ids: list[str] = Field(default_factory=list)
    iocs: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)  # EvidenceRef.evidence_id
    event_indices: list[int] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class MitreMapping(BaseModel):
    technique_id: str
    name: str = ""
    tactic: Optional[str] = None
    confidence: float = 0.5
    severity: str = "medium"
    hit_count: int = 0
    evidence_refs: list[str] = Field(default_factory=list)
    description: str = ""


class RiskAssessment(BaseModel):
    score: int = 0
    level: RiskLevel = RiskLevel.BASSO
    raw_score: float = 0.0
    breakdown: list[dict[str, Any]] = Field(default_factory=list)


class LLMNarrative(BaseModel):
    """Validated structured narrative from local LLM (never invents MITRE IDs)."""

    summary: str = ""
    risk_commentary: str = ""
    investigator_actions: list[str] = Field(default_factory=list)
    forensic_notes: list[str] = Field(default_factory=list)
    residual_questions: list[str] = Field(default_factory=list)
    model: Optional[str] = None
    validated: bool = False
    raw_text: Optional[str] = None
    error: Optional[str] = None


class GraphInsight(BaseModel):
    paths: list[list[str]] = Field(default_factory=list)
    related_techniques: list[dict[str, Any]] = Field(default_factory=list)
    related_iocs: list[dict[str, Any]] = Field(default_factory=list)
    detection_rules: list[dict[str, Any]] = Field(default_factory=list)
    node_count: int = 0
    edge_count: int = 0


class TimelineEvent(BaseModel):
    order: int
    event_index: int
    timestamp: Optional[str] = None
    image: Optional[str] = None
    command_line: Optional[str] = None
    user: Optional[str] = None
    process_guid: Optional[str] = None
    parent_process_guid: Optional[str] = None
    findings: list[str] = Field(default_factory=list)


class ProcessNode(BaseModel):
    event_index: Optional[int] = None
    guid: Optional[str] = None
    image: Optional[str] = None
    command_line: Optional[str] = None
    user: Optional[str] = None
    children: list["ProcessNode"] = Field(default_factory=list)


class ForensicBundle(BaseModel):
    """Artifacts useful for DFIR casework."""

    timeline: list[TimelineEvent] = Field(default_factory=list)
    process_tree: list[ProcessNode] = Field(default_factory=list)
    parent_child: list[dict[str, Any]] = Field(default_factory=list)
    extracted_iocs: list[dict[str, Any]] = Field(default_factory=list)
    attack_chain: list[str] = Field(default_factory=list)
    case_tags: list[str] = Field(default_factory=list)


class AnalysisRequest(BaseModel):
    intent: Intent = Intent.ANALYZE_LOGS
    raw_input: Optional[str] = None  # file path or IOC string
    context: dict[str, Any] = Field(default_factory=dict)
    options: dict[str, Any] = Field(default_factory=dict)
    request_id: str = Field(default_factory=lambda: _new_id("req"))
    created_at: datetime = Field(default_factory=_utcnow)


class AnalysisResult(BaseModel):
    """Canonical analysis result shared by CLI, API, UI, report."""

    status: str = "ok"
    request_id: Optional[str] = None
    intent: Optional[str] = None
    source_file: Optional[str] = None
    error: Optional[str] = None

    summary: str = ""
    events_parsed: int = 0
    sample_events: list[dict[str, Any]] = Field(default_factory=list)

    findings: list[Finding] = Field(default_factory=list)
    mitre_mappings: list[MitreMapping] = Field(default_factory=list)
    iocs: list[dict[str, Any]] = Field(default_factory=list)
    evidence: list[EvidenceRef] = Field(default_factory=list)

    risk: RiskAssessment = Field(default_factory=RiskAssessment)
    explanation: LLMNarrative = Field(default_factory=LLMNarrative)
    graph: GraphInsight = Field(default_factory=GraphInsight)
    forensic: ForensicBundle = Field(default_factory=ForensicBundle)
    diagnosis: Optional[dict[str, Any]] = None

    # Backward-compatible / debug surfaces
    hits: list[dict[str, Any]] = Field(default_factory=list)
    special_hits: list[dict[str, Any]] = Field(default_factory=list)
    multi_event: dict[str, Any] = Field(default_factory=dict)
    rules_meta: dict[str, Any] = Field(default_factory=dict)
    suppressed_hits: list[dict[str, Any]] = Field(default_factory=list)
    special_hits: list[dict[str, Any]] = Field(default_factory=list)

    created_at: datetime = Field(default_factory=_utcnow)

    def to_legacy_dict(self) -> dict[str, Any]:
        """Dict shape expected by older UI/report paths."""
        data = self.model_dump(mode="json")
        # aliases used historically
        data["file"] = self.source_file
        data["mitre_suggestions"] = [
            {
                "id": m.technique_id,
                "name": m.name,
                "description": m.description,
                "confidence": m.confidence,
                "severity": m.severity,
                "hit_count": m.hit_count,
                "evidence": [
                    e.model_dump()
                    for e in self.evidence
                    if e.evidence_id in m.evidence_refs
                ],
            }
            for m in self.mitre_mappings
        ]
        data["explainability"] = {
            "raw": self.explanation.raw_text
            or self.explanation.summary
            or self.summary,
            "risk_level": self.risk.level.value
            if isinstance(self.risk.level, RiskLevel)
            else self.risk.level,
            "risk_score": self.risk.score,
            "risk_breakdown": self.risk.breakdown,
            "narrative": self.explanation.model_dump(mode="json"),
            "findings_count": len(self.findings),
        }
        data["risk"] = self.risk.model_dump(mode="json")
        if isinstance(data["risk"].get("level"), str) is False:
            data["risk"]["level"] = str(self.risk.level)
        data["risk"]["level"] = (
            self.risk.level.value
            if isinstance(self.risk.level, RiskLevel)
            else str(self.risk.level)
        )
        return data


ProcessNode.model_rebuild()
