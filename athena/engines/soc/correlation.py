class CorrelationEngine:
    def __init__(self, knowledge_graph):
        self.kg = knowledge_graph
        self.rules = [
    # Command and Scripting Interpreter
    {"id": "T1059.001", "keywords": ["powershell", "pwsh"], "fields": ["command_line", "image"]},
    {"id": "T1059.003", "keywords": ["cmd.exe"], "fields": ["command_line", "image"]},
    {"id": "T1059.005", "keywords": ["cscript", "wscript"], "fields": ["command_line", "image"]},
    {"id": "T1059.007", "keywords": ["javascript", "jscript"], "fields": ["command_line", "image"]},

    # Windows Management Instrumentation
    {"id": "T1047", "keywords": ["wmic", "wmiprvse"], "fields": ["command_line", "image"]},

    # Scheduled Task
    {"id": "T1053.005", "keywords": ["schtasks"], "fields": ["command_line", "image"]},

    # Remote Services
    {"id": "T1021.002", "keywords": ["psexec"], "fields": ["command_line", "image"]},

    # System Binary Proxy Execution
    {"id": "T1218.011", "keywords": ["rundll32"], "fields": ["command_line", "image"]},
    {"id": "T1218.010", "keywords": ["regsvr32"], "fields": ["command_line", "image"]},
    {"id": "T1218.005", "keywords": ["mshta"], "fields": ["command_line", "image"]},
    {"id": "T1218.007", "keywords": ["msiexec"], "fields": ["command_line", "image"]},

    # Ingress Tool Transfer
    {"id": "T1105", "keywords": ["certutil", "bitsadmin"], "fields": ["command_line", "image"]},

    # BITS Jobs
    {"id": "T1197", "keywords": ["bitsadmin"], "fields": ["command_line", "image"]},

    # Masquerading
    {"id": "T1036", "keywords": ["svchost.exe", "lsass.exe"], "fields": ["image"]},  # semplice check su path sospetti lo aggiungeremo dopo

    # Process Injection related binaries
    {"id": "T1055", "keywords": ["mavinject", "injector"], "fields": ["command_line", "image"]},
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