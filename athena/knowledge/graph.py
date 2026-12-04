import json
from pathlib import Path

class KnowledgeGraph:
    def __init__(self):
        self.techniques = {}
        self.tactics = {}

    def load_mitre(self, path):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        for obj in data.get("objects", []):
            if obj.get("type") == "attack-pattern":
                tech_id = None
                for ref in obj.get("external_references", []):
                    if ref.get("source_name") == "mitre-attack":
                        tech_id = ref.get("external_id")
                        break
                if tech_id:
                    self.techniques[tech_id] = {
                        "id": tech_id,
                        "name": obj.get("name"),
                        "description": (obj.get("description") or "")[:500],
                    }

    def get_technique(self, tech_id):
        return self.techniques.get(tech_id.upper())
    
    def search_by_name(self, keyword):
        keyword = keyword.lower()
        return [
            t for t in self.techniques.values()
            if keyword in (t.get("name") or "").lower()
    ]