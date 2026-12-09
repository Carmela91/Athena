class CorrelationEngine:
    def __init__(self, knowledge_graph):
        self.kg = knowledge_graph
        self.rules = [
            {"id": "T1059.001", "keywords": ["powershell", "pwsh"], "fields": ["command_line", "image"]},
            {"id": "T1059.003", "keywords": ["cmd.exe"], "fields": ["command_line", "image"]},
            {"id": "T1059.005", "keywords": ["cscript", "wscript"], "fields": ["command_line", "image"]},
            {"id": "T1047", "keywords": ["wmic", "wmiprvse"], "fields": ["command_line", "image"]},
            {"id": "T1053.005", "keywords": ["schtasks"], "fields": ["command_line", "image"]},
            {"id": "T1021.002", "keywords": ["psexec"], "fields": ["command_line", "image"]},
            {"id": "T1218.011", "keywords": ["rundll32"], "fields": ["command_line", "image"]},
            {"id": "T1218.010", "keywords": ["regsvr32"], "fields": ["command_line", "image"]},
            {"id": "T1218.005", "keywords": ["mshta"], "fields": ["command_line", "image"]},
            {"id": "T1105", "keywords": ["certutil", "bitsadmin"], "fields": ["command_line", "image"]},
            {"id": "T1197", "keywords": ["bitsadmin"], "fields": ["command_line", "image"]},
        ]

    def correlate(self, events):
        hints = []
        for event in events:
            for rule in self.rules:
                matched = False
                for field in rule["fields"]:
                    value = (event.get(field) or "").lower()
                    if any(kw in value for kw in rule["keywords"]):
                        matched = True
                        break
                if matched:
                    tech = self.kg.get_technique(rule["id"])
                    if tech:
                        hints.append(tech)

        seen = set()
        unique = []
        for t in hints:
            if t.get("id") not in seen:
                seen.add(t["id"])
                unique.append(t)
        return unique

    def correlate_multi(self, events: list[dict]) -> dict:
        parent_child = []
        sequences = []
        behaviors = []

        by_guid = {ev.get("process_guid"): ev for ev in events if ev.get("process_guid")}
        for ev in events:
            parent_guid = ev.get("parent_process_guid") or ev.get("ParentProcessGuid")
            if parent_guid and parent_guid in by_guid:
                parent = by_guid[parent_guid]
                parent_child.append({
                    "parent": parent.get("image"),
                    "child": ev.get("image"),
                    "child_cmd": ev.get("command_line")
                })

        images = [(e.get("image") or "").lower() for e in events]
        cmds = [(e.get("command_line") or "").lower() for e in events]
        all_text = " ".join(images + cmds)

        # LOLBins chain
        lolbins = ["powershell", "cmd.exe", "wmic", "rundll32", "regsvr32", "mshta", "certutil", "bitsadmin"]
        lolbin_hits = [lb for lb in lolbins if lb in all_text]
        if len(lolbin_hits) >= 2:
            behaviors.append({
                "type": "LOLBins Chain",
                "severity": "HIGH",
                "details": f"Rilevati più LOLBins: {', '.join(lolbin_hits)}",
                "mitre": ["T1218", "T1059"]
            })

        # PowerShell + download
        if "powershell" in all_text and any(x in all_text for x in ["invoke-webrequest", "iwr", "curl", "wget", "downloadstring", "certutil", "bitsadmin"]):
            sequences.append({
                "type": "PowerShell Download / Execution",
                "severity": "HIGH",
                "description": "PowerShell usato insieme a funzionalità di download",
                "mitre": ["T1059.001", "T1105"]
            })

        # Persistence
        if any(x in all_text for x in ["schtasks", "reg add", "startup", "runonce"]):
            behaviors.append({
                "type": "Possible Persistence",
                "severity": "MEDIUM",
                "details": "Attività compatibile con meccanismi di persistenza",
                "mitre": ["T1053", "T1547"]
            })

        return {
            "parent_child": parent_child[:15],
            "sequences": sequences,
            "behaviors": behaviors
        }