
"""Differential diagnosis schemas — competing forensic hypotheses."""

from __future__ import annotations

from enum import Enum
from typing import Any, Optional
from uuid import uuid4

from pydantic import BaseModel, Field


def _hid(prefix: str = "hyp") -> str:
    return f"{prefix}-{uuid4().hex[:10]}"


class HypothesisKind(str, Enum):
    MALICIOUS_CHAIN = "malicious_chain"
    CREDENTIAL_ACCESS = "credential_access"
    WEB_EXPLOIT = "web_exploit"
    MALWARE_EXECUTION = "malware_execution"
    PERSISTENCE = "persistence"
    AI_AGENT_MEDIATED = "ai_agent_mediated"
    BENIGN_ADMIN = "benign_admin"
    NOISE_FALSE_POSITIVE = "noise_false_positive"
    INSUFFICIENT_DATA = "insufficient_data"


class ClaimPolarity(str, Enum):
    SUPPORT = "support"
    CONTRADICT = "contradict"


class Claim(BaseModel):
    claim_id: str = Field(default_factory=lambda: _hid("clm"))
    polarity: ClaimPolarity
    statement: str
    weight: float = 1.0
    evidence_refs: list[str] = Field(default_factory=list)
    event_indices: list[int] = Field(default_factory=list)
    mitre_ids: list[str] = Field(default_factory=list)
    source: str = "engine"  # engine | detector | graph | forensic
    metadata: dict[str, Any] = Field(default_factory=dict)


class MissingEvidence(BaseModel):
    item_id: str = Field(default_factory=lambda: _hid("miss"))
    description: str
    why_it_matters: str = ""
    suggested_action: str = ""
    priority: str = "medium"  # low|medium|high
    related_hypothesis_ids: list[str] = Field(default_factory=list)


class Hypothesis(BaseModel):
    hypothesis_id: str = Field(default_factory=lambda: _hid("hyp"))
    kind: HypothesisKind
    title: str
    narrative: str = ""
    confidence: float = 0.0  # 0..1 deterministic
    support_score: float = 0.0
    contradict_score: float = 0.0
    claims: list[Claim] = Field(default_factory=list)
    missing_evidence: list[MissingEvidence] = Field(default_factory=list)
    mitre_ids: list[str] = Field(default_factory=list)
    attack_phases: list[str] = Field(default_factory=list)
    counterfactual: dict[str, Any] = Field(default_factory=dict)
    contribution_breakdown: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    rank: int = 0



class EvidenceContribution(BaseModel):
    """Signed contribution of one claim to hypothesis confidence."""

    claim_id: str
    polarity: str
    weight: float = 1.0
    statement: str = ""
    signed_contribution: float = 0.0
    delta_if_removed: float = 0.0
    event_indices: list[int] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    mitre_ids: list[str] = Field(default_factory=list)
    source: str = "engine"


class HypothesisBreakdown(BaseModel):
    hypothesis_id: str
    title: str = ""
    kind: str = ""
    confidence: float = 0.0
    support_score: float = 0.0
    contradict_score: float = 0.0
    contributions: list[EvidenceContribution] = Field(default_factory=list)
    top_driver_claim_id: Optional[str] = None
    top_driver_statement: Optional[str] = None
    top_driver_delta: Optional[float] = None


class GraphNode(BaseModel):
    id: str
    kind: str  # hypothesis | claim | evidence | event | missing
    label: str = ""
    confidence: Optional[float] = None
    polarity: Optional[str] = None
    weight: Optional[float] = None
    meta: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    source: str
    target: str
    rel: str  # supports | contradicts | grounded_in | gap_for
    weight: float = 1.0
    label: str = ""


class DiagnosisGraph(BaseModel):
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    leading_hypothesis_id: Optional[str] = None
    stats: dict[str, Any] = Field(default_factory=dict)


class StoryboardStep(BaseModel):
    order: int = 0
    phase: str = "unknown"
    title: str = ""
    description: str = ""
    mitre_ids: list[str] = Field(default_factory=list)
    event_indices: list[int] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    confidence: float = 0.5
    raw_snippets: list[str] = Field(default_factory=list)
    findings: list[str] = Field(default_factory=list)
    source: str = "engine"


class NarrativeSegment(BaseModel):
    order: int = 0
    phase: str = "unknown"
    timestamp: Optional[str] = None
    text: str = ""
    event_indices: list[int] = Field(default_factory=list)
    mitre_ids: list[str] = Field(default_factory=list)
    anchored: bool = True
    source_step: Optional[int] = None


class HuntSuggestion(BaseModel):
    suggestion_id: str = Field(default_factory=lambda: _hid("hunt"))
    title: str = ""
    why: str = ""
    checks: list[str] = Field(default_factory=list)
    priority: str = "medium"
    related_hypothesis_ids: list[str] = Field(default_factory=list)
    based_on_phases: list[str] = Field(default_factory=list)

class DiagnosisReport(BaseModel):
    """Full differential diagnosis for a case."""

    diagnosis_id: str = Field(default_factory=lambda: _hid("dx"))
    case_ref: Optional[str] = None
    leading_hypothesis_id: Optional[str] = None
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    missing_evidence: list[MissingEvidence] = Field(default_factory=list)
    investigator_priorities: list[str] = Field(default_factory=list)
    contribution_breakdowns: list[dict[str, Any]] = Field(default_factory=list)
    diagnosis_graph: dict[str, Any] = Field(default_factory=dict)
    diagnosis_graph_mermaid: str = ""
    diagnosis_graph_ascii: str = ""
    pivot_claims: list[dict[str, Any]] = Field(default_factory=list)
    storyboard: list[dict[str, Any]] = Field(default_factory=list)
    narrative_segments: list[dict[str, Any]] = Field(default_factory=list)
    hunt_suggestions: list[dict[str, Any]] = Field(default_factory=list)
    next_likely_steps: list[dict[str, Any]] = Field(default_factory=list)
    case_fingerprint: dict[str, Any] = Field(default_factory=dict)
    similar_cases: list[dict[str, Any]] = Field(default_factory=list)
    stored_case: Optional[dict[str, Any]] = None
    case_memory: dict[str, Any] = Field(default_factory=dict)
    method_notes: str = (
        "Hypothesis confidences are deterministic (support/contradict weights). "
        "LLM does not create or rank hypotheses."
    )
    version: str = "2.0"

    def leading(self) -> Optional[Hypothesis]:
        if not self.hypotheses:
            return None
        if self.leading_hypothesis_id:
            for h in self.hypotheses:
                if h.hypothesis_id == self.leading_hypothesis_id:
                    return h
        return self.hypotheses[0]
