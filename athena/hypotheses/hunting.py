
"""Threat Hunting Assistant + next-likely adversary steps."""

from __future__ import annotations

from typing import Any

from athena.hypotheses.schema import HuntSuggestion, Hypothesis, HypothesisKind, MissingEvidence
from athena.models.contracts import AnalysisResult

_PLAYBOOKS: list[dict[str, Any]] = [
    {
        "id": "hunt-persistence-followup",
        "when_phases": {"persistence"},
        "when_kinds": {HypothesisKind.PERSISTENCE, HypothesisKind.MALICIOUS_CHAIN},
        "when_text": ("persist", "schtask", "run key", "run once", "startup"),
        "title": "Follow-up su persistenza",
        "checks": [
            "Scheduled tasks (schtasks / TaskScheduler Operational)",
            "Registry Run/RunOnce keys e Services (Sysmon 13)",
            "Nuovi servizi Windows creati nella stessa window",
            "WMI permanent event subscriptions",
            "Startup folder / user logon scripts",
        ],
        "priority": "high",
        "why": "La persistenza e un perno: conferma il meccanismo e cerca path di rientro secondari.",
    },
    {
        "id": "hunt-execution-ps",
        "when_phases": {"execution"},
        "when_text": ("powershell", "encoded", "cmd.exe", "wscript", "cscript", "mshta", "lolbin"),
        "title": "Deep-dive execution / LOLBin",
        "checks": [
            "Command line completa e parent process",
            "Script block logging / Transcription PowerShell",
            "Download cradle (IWR/IEX, bitsadmin, certutil -urlcache)",
            "Child processes anomali da office/browser",
            "Hash del payload scaricato se path noti",
        ],
        "priority": "high",
        "why": "L execution tipicamente apre download, evasion e follow-on.",
    },
    {
        "id": "hunt-c2-network",
        "when_phases": {"command-and-control", "exfiltration"},
        "when_text": ("beacon", "c2", "outbound", "dns", "exfil"),
        "when_missing_net": True,
        "title": "Network / C2 pivot",
        "checks": [
            "Sysmon 3 (Network) e 22 (DNS) nella stessa window",
            "Proxy/firewall allow log verso domini rari",
            "Connessioni ricorrenti (beacon) dallo stesso process GUID",
            "DNS tunneling / high entropy queries",
        ],
        "priority": "high",
        "why": "Senza telemetria di rete non si distingue attivita locale da C2/exfil.",
    },
    {
        "id": "hunt-creds",
        "when_phases": {"credential-access"},
        "when_kinds": {HypothesisKind.CREDENTIAL_ACCESS},
        "when_text": ("lsass", "mimikatz", "sam", "credential", "cookie", "dpapi"),
        "title": "Credential access validation",
        "checks": [
            "Sysmon 10 (ProcessAccess) verso lsass.exe",
            "Event 4656/4663 su SAM/SECURITY/NTDS se DC",
            "Creazione di dump file (*.dmp) e tool noti",
            "Accesso a browser Login Data / Cookies",
            "Logon successivi anomali (4624 type 3/10)",
        ],
        "priority": "high",
        "why": "I segnali string-based non bastano: serve conferma di accesso a secret store.",
    },
    {
        "id": "hunt-malware-payload",
        "when_kinds": {HypothesisKind.MALWARE_EXECUTION},
        "when_text": ("yara", "assembly", "shellcode", "hash_ioc", "inject", "pe_triage", "packer"),
        "title": "Payload / malware confirmation",
        "checks": [
            "SHA256 di Image/path sospetti e pivot su TI locale/KG",
            "PE triage: imphash, imports sospetti, sezioni high-entropy/RWX",
            "YARA su file quarantena / memory se acquisita",
            "Module load (Sysmon 7) di DLL non firmate",
            "Process hollowing / injection (Sysmon 8/10)",
        ],
        "priority": "high",
        "why": "Distingue living-off-the-land da payload custom/noto.",
    },
    {
        "id": "hunt-ai-agent-abuse",
        "when_kinds": {HypothesisKind.AI_AGENT_MEDIATED},
        "when_text": ("mcp", "tool_call", "agent", "cursor", "langchain", "ollama", "prompt"),
        "title": "AI-agent mediated activity",
        "checks": [
            "Process tree: parent agent/IDE → powershell/cmd/curl",
            "Config MCP / plugin list e tool policy dell'app",
            "Transcript / tool-call log nella stessa finestra temporale",
            "Outbound verso API LLM (OpenAI/Anthropic/Ollama) correlato al PID agent",
            "Accesso a .env, chiavi SSH, browser cookies da processo agent",
            "Baseline dev: l'utente usa abitualmente agent/IDE su quell'host?",
        ],
        "priority": "high",
        "why": "Gli attacchi agent-mediated lasciano tracce di orchestrazione e tool-use, non solo di payload.",
    },
    {
        "id": "hunt-web-sqli",
        "when_kinds": {HypothesisKind.WEB_EXPLOIT},
        "when_text": ("sqli", "sql injection", "web shell", "t1190"),
        "title": "Web exploit / SQLi hunt",
        "checks": [
            "Access/error log WAF/IIS/Apache/Nginx stessa window",
            "Query SQL raw o DB audit con pattern injection",
            "Web shell path creation (Sysmon 11 su wwwroot)",
            "Process spawn da worker pool (w3wp, httpd, java)",
        ],
        "priority": "high",
        "why": "Command-line alone raramente chiude un case web-borne.",
    },
    {
        "id": "hunt-lateral",
        "when_phases": {"lateral-movement"},
        "when_text": ("psexec", "wmi", "smb", "winrm", "lateral"),
        "title": "Lateral movement sweep",
        "checks": [
            "4624 type 3 su host adiacenti / 4648 explicit logon",
            "Service installation remota (7045) e admin shares",
            "Sysmon 3 verso porte 445/135/5985/5986",
        ],
        "priority": "medium",
        "why": "Uno stage locale spesso precede spread.",
    },
    {
        "id": "hunt-baseline-benign",
        "when_kinds": {HypothesisKind.BENIGN_ADMIN},
        "title": "Baseline / change-control",
        "checks": [
            "Ticket di change / manutenzione nella window",
            "Baseline storiche dello stesso user/host",
            "Allowlist aziendale e software distribution",
        ],
        "priority": "medium",
        "why": "Chiude o confuta l ipotesi benigna con contesto organizzativo.",
    },
]


def _blob_from_result(result: AnalysisResult, hyps: list[Hypothesis]) -> str:
    parts: list[str] = []
    for f in result.findings:
        parts.append(f.title)
        parts.append(f.description)
        parts.extend(f.tags or [])
    for s in (result.multi_event or {}).get("sequences") or []:
        parts.append(str(s.get("type") or ""))
        parts.append(str(s.get("description") or ""))
    for b in (result.multi_event or {}).get("behaviors") or []:
        parts.append(str(b.get("type") or ""))
        parts.append(str(b.get("details") or ""))
    for h in hyps:
        parts.append(h.title)
        parts.append(h.narrative)
        parts.extend(h.attack_phases or [])
        parts.extend(h.tags or [])
        for c in h.claims:
            parts.append(c.statement)
    return " ".join(parts).lower()


def _phases(hyps: list[Hypothesis], result: AnalysisResult) -> set[str]:
    p: set[str] = set()
    for h in hyps:
        for a in h.attack_phases or []:
            p.add(str(a).lower())
    for m in result.mitre_mappings:
        tid = (m.technique_id or "").upper()
        if tid.startswith(("T1059", "T1204", "T1127", "T1620")):
            p.add("execution")
        if tid.startswith(("T1547", "T1053", "T1543")):
            p.add("persistence")
        if tid.startswith(("T1003", "T1555")):
            p.add("credential-access")
        if tid.startswith(("T1071", "T1105", "T1571")):
            p.add("command-and-control")
        if tid.startswith(("T1190", "T1566")):
            p.add("initial-access")
    return p


def build_hunt_suggestions(
    result: AnalysisResult,
    hypotheses: list[Hypothesis],
    missing: list[MissingEvidence] | None = None,
) -> list[HuntSuggestion]:
    blob = _blob_from_result(result, hypotheses)
    phases = _phases(hypotheses, result)
    kinds = {h.kind for h in hypotheses[:4]}
    has_net = any((i.get("type") in {"ip", "domain", "url"}) for i in (result.iocs or []))
    out: list[HuntSuggestion] = []
    seen: set[str] = set()

    for pb in _PLAYBOOKS:
        pid = pb["id"]
        hit = False
        if pb.get("when_phases") and (phases & set(pb["when_phases"])):
            hit = True
        if pb.get("when_kinds") and (kinds & set(pb["when_kinds"])):
            hit = True
        for t in pb.get("when_text") or ():
            if t.lower() in blob:
                hit = True
                break
        if pb.get("when_missing_net") and not has_net:
            hit = True
        if not hit or pid in seen:
            continue
        seen.add(pid)
        rel = [
            h.hypothesis_id
            for h in hypotheses
            if h.kind in (pb.get("when_kinds") or set())
            or any(ph in (h.attack_phases or []) for ph in (pb.get("when_phases") or set()))
        ][:6]
        out.append(
            HuntSuggestion(
                suggestion_id=pid,
                title=pb["title"],
                why=pb.get("why") or "",
                checks=list(pb.get("checks") or []),
                priority=str(pb.get("priority") or "medium"),
                related_hypothesis_ids=rel,
                based_on_phases=sorted(phases & set(pb.get("when_phases") or set())),
            )
        )

    for m in missing or []:
        desc = m.description if hasattr(m, "description") else m.get("description")
        action = m.suggested_action if hasattr(m, "suggested_action") else m.get("suggested_action")
        pri = m.priority if hasattr(m, "priority") else m.get("priority", "medium")
        mid = m.item_id if hasattr(m, "item_id") else m.get("item_id", "miss")
        if str(pri) != "high":
            continue
        sid = f"miss-{mid}"
        if sid in seen:
            continue
        seen.add(sid)
        why = m.why_it_matters if hasattr(m, "why_it_matters") else m.get("why_it_matters") or ""
        rel_ids = list(
            m.related_hypothesis_ids
            if hasattr(m, "related_hypothesis_ids")
            else m.get("related_hypothesis_ids") or []
        )
        out.append(
            HuntSuggestion(
                suggestion_id=sid,
                title=f"Missing evidence: {desc}",
                why=why,
                checks=[str(action)] if action else [str(desc)],
                priority="high",
                related_hypothesis_ids=rel_ids,
            )
        )

    prio = {"high": 0, "medium": 1, "low": 2}
    out.sort(key=lambda s: prio.get(s.priority, 9))
    return out[:12]


def next_likely_steps(
    result: AnalysisResult,
    hypotheses: list[Hypothesis],
    storyboard_phases: list[str] | None = None,
) -> list[dict[str, Any]]:
    observed = set(p.lower() for p in (storyboard_phases or []))
    for h in hypotheses[:3]:
        for a in h.attack_phases or []:
            observed.add(str(a).lower())
    if "c2" in observed:
        observed.add("command-and-control")

    progression = [
        ("initial-access", "execution", "T1059.001", "Execution via scripting (PowerShell/cmd)"),
        ("execution", "defense-evasion", "T1027", "Obfuscation / encoded commands / packing"),
        ("execution", "persistence", "T1053.005", "Scheduled task or Run key persistence"),
        ("execution", "credential-access", "T1003.001", "LSASS / credential dumping"),
        ("persistence", "credential-access", "T1003.001", "Credential access after foothold"),
        ("persistence", "command-and-control", "T1071.001", "C2 channel over web protocols"),
        ("credential-access", "lateral-movement", "T1021.002", "SMB / lateral with stolen creds"),
        ("command-and-control", "collection", "T1005", "Local data staging"),
        ("collection", "exfiltration", "T1041", "Exfiltration over C2 channel"),
        ("execution", "impact", "T1486", "Ransomware / destructive impact"),
    ]

    mitre_seen = set()
    for m in result.mitre_mappings:
        mitre_seen.add(m.technique_id.upper())
    for h in hypotheses:
        for t in h.mitre_ids:
            mitre_seen.add(str(t).upper())

    suggestions: list[dict[str, Any]] = []
    for need, nxt, tech, label in progression:
        if need in observed and nxt not in observed:
            if tech.upper() in mitre_seen:
                continue
            suggestions.append(
                {
                    "from_phase": need,
                    "expected_phase": nxt,
                    "technique_id": tech,
                    "label": label,
                    "rationale": (
                        f"Osservata fase «{need}» senza evidenza di «{nxt}». "
                        f"Prior analitico (non detection): verificare {tech}."
                    ),
                    "priority": "high" if need in {"execution", "persistence", "credential-access"} else "medium",
                }
            )

    seen_phase: set[str] = set()
    uniq = []
    for s in suggestions:
        if s["expected_phase"] in seen_phase:
            continue
        seen_phase.add(s["expected_phase"])
        uniq.append(s)
    return uniq[:6]
