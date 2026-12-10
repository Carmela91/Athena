"""Local LLM client with validated structured JSON output."""

from __future__ import annotations

import json
import re
from typing import Any

from athena.models.contracts import AnalysisResult, LLMNarrative, RiskLevel

try:
    import ollama
except ImportError:  # pragma: no cover
    ollama = None


class OllamaClient:
    def __init__(self, model: str = "qwen2.5:3b", timeout_s: int = 120):
        self.model = model
        self.timeout_s = timeout_s

    def explain(self, analysis_result: dict | AnalysisResult) -> str:
        """Backward compatible plain-text explanation."""
        narrative = self.explain_structured(analysis_result)
        if narrative.raw_text:
            return narrative.raw_text
        parts = [
            f"RIASSUNTO:\n{narrative.summary}",
            f"RISCHIO COMMENTO:\n{narrative.risk_commentary}",
            "AZIONI:",
            *[f"{i+1}. {a}" for i, a in enumerate(narrative.investigator_actions)],
            "NOTE FORENSI:",
            *[f"- {n}" for n in narrative.forensic_notes],
        ]
        return "\n".join(parts)

    def explain_structured(self, analysis_result: dict | AnalysisResult) -> LLMNarrative:
        if isinstance(analysis_result, AnalysisResult):
            payload = analysis_result.model_dump(mode="json")
            allowed_mitre = [m.technique_id for m in analysis_result.mitre_mappings]
            risk_level = (
                analysis_result.risk.level.value
                if isinstance(analysis_result.risk.level, RiskLevel)
                else str(analysis_result.risk.level)
            )
            risk_score = analysis_result.risk.score
            det_summary = analysis_result.summary
            findings_brief = [
                {
                    "title": f.title,
                    "kind": f.kind.value if hasattr(f.kind, "value") else f.kind,
                    "severity": f.severity,
                    "mitre": f.mitre_ids,
                    "evidence_refs": f.evidence_refs[:4],
                }
                for f in analysis_result.findings[:20]
            ]
            evidence_brief = [
                {
                    "id": e.evidence_id,
                    "event_index": e.event_index,
                    "field": e.field,
                    "token": e.matched_token,
                    "snippet": (e.snippet or "")[:160],
                }
                for e in analysis_result.evidence[:25]
            ]
        else:
            payload = analysis_result
            allowed_mitre = [
                t.get("id")
                for t in payload.get("mitre_suggestions")
                or payload.get("mitre_mappings")
                or []
            ]
            risk = payload.get("risk") or {}
            risk_level = risk.get("level", "N/A")
            risk_score = risk.get("score", 0)
            det_summary = payload.get("summary", "")
            findings_brief = payload.get("findings") or []
            evidence_brief = payload.get("evidence") or []

        # Fallback deterministic narrative if Ollama unavailable
        fallback = self._fallback_narrative(
            det_summary, risk_level, risk_score, allowed_mitre, findings_brief
        )

        import os

        if os.environ.get("ATHENA_OFFLINE_LLM", "").lower() in {"1", "true", "yes"}:
            fallback.error = "offline_mode"
            return fallback

        if ollama is None:
            fallback.error = "ollama package not installed"
            return fallback

        prompt = f"""Sei un senior DFIR / SOC investigator. NON inventare technique MITRE, IOC o eventi.
Usa SOLO i dati forniti. Risk level e score sono già calcolati dal motore deterministico: non cambiarli.
Rispondi SOLO con JSON valido (niente markdown) con chiavi:
{{
  "summary": "2-3 frasi in italiano sul caso",
  "risk_commentary": "perché il rischio è coerente con le evidence",
  "investigator_actions": ["azione forense 1", "azione 2", "azione 3", "azione 4"],
  "forensic_notes": ["nota su timeline/process tree/ioc"],
  "residual_questions": ["cosa verificare ancora"]
}}

Dati ancorati:
- summary_deterministico: {det_summary}
- risk_level: {risk_level}
- risk_score: {risk_score}
- mitre_consentite: {allowed_mitre}
- findings: {json.dumps(findings_brief, ensure_ascii=False)[:4000]}
- evidence: {json.dumps(evidence_brief, ensure_ascii=False)[:4000]}
"""
        try:
            response = ollama.chat(
                model=self.model,
                messages=[{"role": "user", "content": prompt}],
                options={"temperature": 0.2},
            )
            content = response.get("message", {}).get("content") or ""
            parsed = self._parse_json(content)
            if not parsed:
                fallback.raw_text = content
                fallback.error = "invalid_json_from_model"
                return fallback

            narrative = LLMNarrative(
                summary=str(parsed.get("summary") or fallback.summary),
                risk_commentary=str(
                    parsed.get("risk_commentary") or fallback.risk_commentary
                ),
                investigator_actions=self._str_list(
                    parsed.get("investigator_actions"), fallback.investigator_actions
                ),
                forensic_notes=self._str_list(
                    parsed.get("forensic_notes"), fallback.forensic_notes
                ),
                residual_questions=self._str_list(
                    parsed.get("residual_questions"), fallback.residual_questions
                ),
                model=self.model,
                validated=True,
                raw_text=content,
            )
            # scrub any invented MITRE IDs not in allow-list
            allowed = {m.upper() for m in allowed_mitre if m}
            narrative.summary = self._scrub_mitre(narrative.summary, allowed)
            narrative.risk_commentary = self._scrub_mitre(
                narrative.risk_commentary, allowed
            )
            return narrative
        except Exception as e:
            fallback.error = str(e)
            return fallback

    @staticmethod
    def _str_list(value: Any, default: list[str]) -> list[str]:
        if not isinstance(value, list):
            return default
        out = [str(x).strip() for x in value if str(x).strip()]
        return out or default

    @staticmethod
    def _parse_json(text: str) -> dict | None:
        text = text.strip()
        if text.startswith("```"):
            text = re.sub(r"^```(?:json)?\s*", "", text)
            text = re.sub(r"\s*```$", "", text)
        try:
            data = json.loads(text)
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            m = re.search(r"\{.*\}", text, flags=re.S)
            if not m:
                return None
            try:
                data = json.loads(m.group(0))
                return data if isinstance(data, dict) else None
            except json.JSONDecodeError:
                return None

    @staticmethod
    def _scrub_mitre(text: str, allowed: set[str]) -> str:
        def repl(match: re.Match) -> str:
            tid = match.group(0).upper()
            return tid if tid in allowed or not allowed else "[technique redacted]"

        return re.sub(r"T\d{4}(?:\.\d{3})?", repl, text or "")

    @staticmethod
    def _fallback_narrative(
        det_summary: str,
        risk_level: str,
        risk_score: int,
        mitre: list[str],
        findings: list[Any],
    ) -> LLMNarrative:
        actions = [
            "Preservare il raw log e calcolare hash del file di case",
            "Ricostruire la process tree e marcare i nodi con finding",
            "Pivotare sugli IOC estratti (IP/URL/hash) nel KG e nei log adiacenti",
            "Verificare persistenza (task/run key) e eventuale lateral movement",
        ]
        notes = [
            f"Risk deterministico: {risk_level} ({risk_score})",
            f"MITRE consentite dal motore: {', '.join(mitre) if mitre else 'nessuna'}",
            f"Finding strutturati: {len(findings)}",
        ]
        return LLMNarrative(
            summary=det_summary
            or "Analisi completata con motore deterministico; LLM non disponibile.",
            risk_commentary=(
                "Il livello di rischio deriva da weight×severity×confidence su technique, "
                "sequenze process-tree e comportamenti (LOLBin/persistenza), non da stime LLM."
            ),
            investigator_actions=actions,
            forensic_notes=notes,
            residual_questions=[
                "Esistono eventi prima del primo nodo della chain?",
                "L'account coinvolto ha baselined activity legittima?",
            ],
            validated=True,
            model=None,
        )


