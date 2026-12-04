import ollama

class OllamaClient:
    def __init__(self, model: str = "qwen2.5:3b"):
        self.model = model

    def explain(self, analysis_result: dict) -> str:
        suggestions = analysis_result.get("mitre_suggestions", [])
        tech_names = [f"{t['id']} - {t['name']}" for t in suggestions]
        tech_str = "\n".join(f"- {t}" for t in tech_names) if tech_names else "Nessuna"

        prompt = f"""Sei un analista SOC. Rispondi SOLO in questo formato esatto, in italiano:

RIASSUNTO:
[1-2 frasi]

RISCHIO: [BASSO|MEDIO|ALTO]
MOTIVAZIONE: [breve]

EVIDENZE:
- [punto 1]
- [punto 2]

TECHNIQUE:
{tech_str}

AZIONI:
1. [azione]
2. [azione]
3. [azione]

Dati:
Eventi: {analysis_result.get('events_parsed', 0)}
Sample: {analysis_result.get('sample', [])}
"""
        try:
            response = ollama.chat(
                model=self.model,
                messages=[{"role": "user", "content": prompt}]
        )
            return response["message"]["content"]
        except Exception as e:
            return f"Errore Ollama: {e}"