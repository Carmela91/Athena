"""Minimal FastAPI REST surface for Athena (local-first integrations)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from athena.cases.workbench import CaseWorkbench
from athena.export.redaction import redact_obj
from athena.hypotheses.whatif import what_if_from_diagnosis_dict
from athena.hypotheses.weights import WeightStore
from athena.knowledge.case_memory import CaseMemory
from athena.knowledge.graph import KnowledgeGraph
from athena.models.contracts import AnalysisRequest, Intent
from athena.orchestrator.orchestrator import Orchestrator

app = FastAPI(
    title="Athena API",
    description="Local DFIR differential diagnosis API",
    version="0.2.0",
)


class AnalyzeBody(BaseModel):
    path: str = Field(..., description="Absolute or repo-relative path to log JSON/XML")
    enable_llm: bool = False
    enable_diagnosis: bool = True
    enable_memory: bool = True
    persist_memory: bool = False
    redact: bool = False


class FeedbackBody(BaseModel):
    label: str  # tp|fp
    claim: dict[str, Any]
    hypothesis_kind: Optional[str] = None
    analyst: str = "api"
    note: str = ""


class WhatIfBody(BaseModel):
    drop_claim_ids: list[str] = Field(default_factory=list)
    drop_event_indices: list[int] = Field(default_factory=list)


class CaseCreateBody(BaseModel):
    path: str
    title: Optional[str] = None
    analyst: str = "api"
    redact_package: bool = False


def _orch() -> Orchestrator:
    return Orchestrator()


@app.get("/health")
def health():
    return {"status": "ok", "service": "athena", "version": "0.2.0"}


@app.post("/analyze")
def analyze(body: AnalyzeBody):
    path = Path(body.path)
    if not path.exists():
        # try relative to cwd
        path = Path.cwd() / body.path
    if not path.exists():
        raise HTTPException(404, f"file not found: {body.path}")
    result = _orch().run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=str(path),
            options={
                "enable_llm": body.enable_llm,
                "enable_diagnosis": body.enable_diagnosis,
                "enable_memory": body.enable_memory,
                "persist_memory": body.persist_memory,
            },
        )
    )
    data = result.to_legacy_dict()
    if body.redact:
        data = redact_obj(data)
    return data


@app.post("/diagnose")
def diagnose(body: AnalyzeBody):
    body.enable_diagnosis = True
    data = analyze(body)
    return {
        "status": data.get("status"),
        "source_file": data.get("source_file") or data.get("file"),
        "diagnosis": data.get("diagnosis"),
        "risk": data.get("risk"),
    }


@app.get("/cases")
def cases_list(limit: int = 50):
    return CaseWorkbench().list_cases(limit=limit)


@app.get("/cases/{case_id}")
def cases_get(case_id: str, redact: bool = False):
    case = CaseWorkbench().get(case_id)
    if not case:
        raise HTTPException(404, "case not found")
    return redact_obj(case) if redact else case


@app.post("/cases")
def cases_create(body: CaseCreateBody):
    path = Path(body.path)
    if not path.exists():
        path = Path.cwd() / body.path
    if not path.exists():
        raise HTTPException(404, f"file not found: {body.path}")
    result = _orch().run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=str(path),
            options={"enable_llm": False, "persist_memory": True},
        )
    )
    case = CaseWorkbench().create_from_analysis(
        result, title=body.title, analyst=body.analyst
    )
    return {"case_id": case.get("case_id"), "status": case.get("status")}


@app.post("/cases/{case_id}/feedback")
def cases_feedback(case_id: str, body: FeedbackBody):
    wb = CaseWorkbench()
    if not wb.get(case_id):
        raise HTTPException(404, "case not found")
    case = wb.add_feedback(
        case_id,
        label=body.label,
        claim=body.claim,
        hypothesis_kind=body.hypothesis_kind,
        analyst=body.analyst,
        note=body.note,
        apply_weights=True,
    )
    return {
        "case_id": case_id,
        "feedback_count": len(case.get("feedback") or []),
        "weights": WeightStore().summary(),
    }


@app.post("/cases/{case_id}/whatif")
def cases_whatif(case_id: str, body: WhatIfBody):
    wb = CaseWorkbench()
    case = wb.get(case_id)
    if not case:
        raise HTTPException(404, "case not found")
    dx = case.get("diagnosis") or {}
    report = what_if_from_diagnosis_dict(
        dx,
        drop_claim_ids=body.drop_claim_ids,
        drop_event_indices=body.drop_event_indices,
    )
    case = wb.add_whatif(case_id, report, analyst="api")
    return {"report": report, "whatif_count": len(case.get("whatif_history") or [])}


@app.get("/memory/similar")
def memory_similar(path: str, top_k: int = 5, min_score: float = 0.18):
    p = Path(path)
    if not p.exists():
        p = Path.cwd() / path
    if not p.exists():
        raise HTTPException(404, f"file not found: {path}")
    result = _orch().run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=str(p),
            options={"enable_llm": False, "enable_memory": False, "persist_memory": False},
        )
    )
    mem = CaseMemory(KnowledgeGraph())
    report = mem.remember_and_match(result, persist=False, top_k=top_k, min_score=min_score)
    return report


@app.get("/weights")
def weights_summary():
    return WeightStore().summary()


@app.get("/eval/run")
def eval_run():
    from athena.eval.runner import run_eval_pack

    return run_eval_pack()


def main():
    import uvicorn

    uvicorn.run("athena.api.server:app", host="127.0.0.1", port=8080, reload=False)


if __name__ == "__main__":
    main()
