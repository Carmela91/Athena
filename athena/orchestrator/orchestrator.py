from athena.knowledge.graph import KnowledgeGraph

class Orchestrator:
    def __init__(self):
        self.kg = KnowledgeGraph()
        try:
            self.kg.load_mitre("enterprise-attack.json")
        except Exception:
            pass

    def handle(self, intent, **kwargs):
        if intent == "investigate":
            return self._investigate(kwargs.get("ioc"))
        elif intent == "analyze":
            return self._analyze(kwargs.get("file"))
        return {"error": "intent non gestito"}

    def _investigate(self, ioc):
        if not ioc:
            return {"error": "manca ioc"}
        if str(ioc).upper().startswith("T"):
            tech = self.kg.get_technique(ioc)
            if tech:
                return {"status": "ok", "type": "mitre_technique", "data": tech}
        return {"status": "ok", "message": f"investigato {ioc}"}

    def _analyze(self, file):
        from athena.engines.soc.sysmon_parser import SysmonParser
        from athena.engines.soc.correlation import CorrelationEngine
        from athena.llm.ollama_client import OllamaClient

        parser = SysmonParser()
        events = parser.parse(file)

        correlator = CorrelationEngine(self.kg)
        mitre_suggestions = correlator.correlate(events)
        multi = correlator.correlate_multi(events)
        # Risk scoring
        risk_score = 0
        risk_score += len(mitre_suggestions) * 15
        risk_score += len(multi.get("sequences", [])) * 25
        risk_score += len(multi.get("behaviors", [])) * 20
        if any(b.get("severity") == "HIGH" for b in multi.get("behaviors", [])):
            risk_score += 20

        risk_level = "BASSO"
        if risk_score >= 70:
            risk_level = "ALTO"
        elif risk_score >= 35:
            risk_level = "MEDIO"

        result = {
            "status": "ok",
            "file": file,
            "events_parsed": len(events),
            "sample": events[:5],
            "mitre_suggestions": mitre_suggestions,
            "multi_event": multi,
            "risk": {
                "score": min(risk_score, 100),
                "level": risk_level
            },
            "explainability": {}
        }
      # Genera spiegazione strutturata
        llm = OllamaClient()
        raw_explanation = llm.explain(result)

      # Per ora mettiamo il testo, poi lo struttureremo meglio
        result["explainability"] = {
            "raw": raw_explanation,
            "techniques_count": len(mitre_suggestions),
            "risk_level": "ALTO" if len(mitre_suggestions) >= 3 else "MEDIO" if len(mitre_suggestions) >= 1 else "BASSO"
}

        return result