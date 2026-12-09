import json
import xml.etree.ElementTree as ET
from pathlib import Path

class SysmonParser:
    MAX_EVENTS = 150
    MAX_FILE_SIZE_MB = 15

    def parse(self, filepath: str) -> list[dict]:
        path = Path(filepath).resolve()

        # Protezione path traversal
        try:
            cwd = Path.cwd().resolve()
            if not str(path).startswith(str(cwd)):
                return [{"error": "Percorso non consentito"}]
        except Exception:
            return [{"error": "Percorso non valido"}]

        if not path.exists():
            return [{"error": f"File non trovato: {filepath}"}]

        # Limite dimensione file
        if path.stat().st_size > self.MAX_FILE_SIZE_MB * 1024 * 1024:
            return [{"error": f"File troppo grande (max {self.MAX_FILE_SIZE_MB} MB)"}]

        suffix = path.suffix.lower()
        if suffix == ".json":
            return self._parse_json(path)
        elif suffix in [".xml", ".evtx"]:
            return self._parse_xml(path)
        else:
            return [{"error": "Formato non supportato. Usa .json o .xml"}]

    def _parse_json(self, path: Path) -> list[dict]:
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
            events = data if isinstance(data, list) else [data]
            return [self._normalize(event) for event in events[:self.MAX_EVENTS]]
        except Exception as e:
            return [{"error": f"Errore JSON: {e}"}]

    def _parse_xml(self, path: Path) -> list[dict]:
        try:
            tree = ET.parse(path)
            root = tree.getroot()
            events = []

            ns = {"ns": "http://schemas.microsoft.com/win/2004/08/events/event"}
            found = root.findall(".//ns:Event", ns)
            if not found:
                found = root.findall(".//Event")

            for event in found[:self.MAX_EVENTS]:
                events.append(self._normalize_xml(event, ns if found else None))

            return events
        except Exception as e:
            return [{"error": f"Errore XML: {e}"}]

    def _normalize(self, event: dict) -> dict:
        return {
            "event_id": event.get("EventID") or event.get("event_id"),
            "image": event.get("Image") or event.get("image"),
            "command_line": event.get("CommandLine") or event.get("command_line"),
            "user": event.get("User") or event.get("user"),
            "parent_image": event.get("ParentImage") or event.get("parent_image"),
            "hashes": event.get("Hashes") or event.get("hashes"),
            "process_guid": event.get("ProcessGuid") or event.get("process_guid"),
        }

    def _normalize_xml(self, event_elem, ns=None) -> dict:
        data = {}

        if ns:
            event_id = event_elem.find(".//ns:EventID", ns)
        else:
            event_id = event_elem.find(".//EventID")
        if event_id is not None and event_id.text:
            data["event_id"] = event_id.text

        if ns:
            event_data = event_elem.find(".//ns:EventData", ns)
        else:
            event_data = event_elem.find(".//EventData")

        if event_data is not None:
            data_elements = event_data.findall("ns:Data", ns) if ns else event_data.findall("Data")
            for data_elem in data_elements:
                name = data_elem.get("Name")
                if name and data_elem.text:
                    data[name] = data_elem.text

        return {
            "event_id": data.get("event_id"),
            "image": data.get("Image"),
            "command_line": data.get("CommandLine"),
            "user": data.get("User"),
            "parent_image": data.get("ParentImage"),
            "hashes": data.get("Hashes"),
            "process_guid": data.get("ProcessGuid"),
            "parent_process_guid": data.get("ParentProcessGuid"),
        }