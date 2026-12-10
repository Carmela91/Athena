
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
    tags: list[str] = Field(default_factory=list)
    rank: int = 0


class DiagnosisReport(BaseModel):
    """Full differential diagnosis for a case."""

    diagnosis_id: str = Field(default_factory=lambda: _hid("dx"))
    case_ref: Optional[str] = None
    leading_hypothesis_id: Optional[str] = None
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    missing_evidence: list[MissingEvidence] = Field(default_factory=list)
    investigator_priorities: list[str] = Field(default_factory=list)
    method_notes: str = (
        "Hypothesis confidences are deterministic (support/contradict weights). "
        "LLM does not create or rank hypotheses."
    )
    version: str = "1.0"

    def leading(self) -> Optional[Hypothesis]:
        if not self.hypotheses:
            return None
        if self.leading_hypothesis_id:
            for h in self.hypotheses:
                if h.hypothesis_id == self.leading_hypothesis_id:
                    return h
        return self.hypotheses[0]
