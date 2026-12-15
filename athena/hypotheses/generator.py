
"""Build competing forensic hypotheses from AnalysisResult facts."""

from __future__ import annotations

from typing import Any

from athena.hypotheses.schema import (
    Claim,
    ClaimPolarity,
    Hypothesis,
    HypothesisKind,
    MissingEvidence,
)
from athena.models.contracts import AnalysisResult, FindingKind


def _ev_ids(result: AnalysisResult, event_indices: list[int] | None = None, kinds: set | None = None) -> list[str]:
    ids = []
    for e in result.evidence:
        if event_indices is not None and e.event_index not in event_indices:
            # still allow if no event index filter match needed for non-event evidence
            if e.event_index is not None:
                continue
        if kinds is not None:
            # kinds apply to findings, not evidence
            pass
        ids.append(e.evidence_id)
    return ids[:12]


def _findings(result: AnalysisResult, *kinds: FindingKind):
    want = set(kinds)
    return [f for f in result.findings if f.kind in want]


def _has_kind(result: AnalysisResult, *kinds: FindingKind) -> bool:
    return bool(_findings(result, *kinds))


def _mitre_set(result: AnalysisResult) -> set[str]:
    s = set()
    for m in result.mitre_mappings:
        s.add(m.technique_id.upper())
    for f in result.findings:
        for t in f.mitre_ids:
            s.add(str(t).upper())
    for h in result.special_hits or []:
        for t in h.get("mitre") or []:
            s.add(str(t).upper())
    return s


def _seq_types(result: AnalysisResult) -> list[dict]:
    return list((result.multi_event or {}).get("sequences") or [])


def _beh_types(result: AnalysisResult) -> list[dict]:
    return list((result.multi_event or {}).get("behaviors") or [])


def _claim(polarity: ClaimPolarity, statement: str, weight: float, evidence_refs: list[str] | None = None,
           event_indices: list[int] | None = None, mitre: list[str] | None = None, source: str = "engine") -> Claim:
    return Claim(
        polarity=polarity,
        statement=statement,
        weight=weight,
        evidence_refs=evidence_refs or [],
        event_indices=event_indices or [],
        mitre_ids=mitre or [],
        source=source,
    )


def generate_hypotheses(result: AnalysisResult) -> list[Hypothesis]:
    """Create 2-5 competing hypotheses from deterministic analysis facts."""
    hyps: list[Hypothesis] = []
    mitre = _mitre_set(result)
    seqs = _seq_types(result)
    behs = _beh_types(result)
    special = result.special_hits or []
    risk = result.risk.score if result.risk else 0

    # Collect evidence refs by detector/kind quickly
    ev_by_rule: dict[str, list[str]] = {}
    for e in result.evidence:
        if e.rule_id:
            ev_by_rule.setdefault(e.rule_id, []).append(e.evidence_id)

    def refs_for_findings(fs) -> list[str]:
        out = []
        for f in fs:
            out.extend(f.evidence_refs or [])
        return list(dict.fromkeys(out))[:15]

    # --- H1: multi-stage malicious chain ---
    h1_claims: list[Claim] = []
    if seqs:
        for s in seqs[:4]:
            h1_claims.append(_claim(
                ClaimPolarity.SUPPORT,
                f"Sequenza ordinata: {s.get('type') or s.get('id')} (eventi {s.get('event_indices')})",
                weight=2.4 if str(s.get("severity", "")).upper() in {"HIGH", "CRITICAL"} else 1.6,
                event_indices=list(s.get("event_indices") or []),
                mitre=list(s.get("mitre") or []),
                source="sequence",
            ))
    if any("lolbin" in str(b.get("type", "")).lower() for b in behs):
        h1_claims.append(_claim(
            ClaimPolarity.SUPPORT,
            "Catena LOLBin multipla sul process tree",
            weight=2.0,
            event_indices=[i for b in behs for i in (b.get("event_indices") or [])][:8],
            source="behavior",
        ))
    if len(mitre) >= 3:
        h1_claims.append(_claim(
            ClaimPolarity.SUPPORT,
            f"Technique MITRE multiple correlate: {', '.join(sorted(mitre)[:8])}",
            weight=1.8,
            mitre=sorted(mitre)[:8],
            evidence_refs=refs_for_findings(_findings(result, FindingKind.TECHNIQUE)),
            source="mitre",
        ))
    if risk >= 70:
        h1_claims.append(_claim(
            ClaimPolarity.SUPPORT,
            f"Risk score deterministico elevato ({risk})",
            weight=1.2,
            source="risk",
        ))
    # contradict H1 if almost no signals
    if not seqs and len(mitre) <= 1 and not special:
        h1_claims.append(_claim(
            ClaimPolarity.CONTRADICT,
            "Pochi segnali multi-stage; catena malevola poco supportata",
            weight=2.5,
            source="engine",
        ))
    if result.suppressed_hits:
        h1_claims.append(_claim(
            ClaimPolarity.CONTRADICT,
            f"Allowlist ha soppresso {len(result.suppressed_hits)} hit (possibile attività baseline)",
            weight=1.0,
            source="allowlist",
        ))

    hyps.append(Hypothesis(
        kind=HypothesisKind.MALICIOUS_CHAIN,
        title="Catena d'attacco multi-stage (execution → follow-on)",
        narrative=(
            "I segnali formano una progressione offensiva coerente sul process tree/timeline, "
            "non un singolo evento isolato."
        ),
        claims=h1_claims,
        mitre_ids=sorted(mitre)[:12],
        attack_phases=["execution", "persistence", "collection"] if seqs else ["execution"],
        tags=["multi-stage", "primary"],
    ))

    # --- H2: web exploit / SQLi ---
    sqli_f = _findings(result, FindingKind.SQLI)
    webish = sqli_f or any((h.get("detector") == "sqli") or "sqli" in str(h.get("category", "")) for h in special)
    h2_claims: list[Claim] = []
    if webish:
        h2_claims.append(_claim(
            ClaimPolarity.SUPPORT,
            "Payload/pattern compatibili con SQL injection o exploit web",
            weight=2.6,
            evidence_refs=refs_for_findings(sqli_f),
            event_indices=[i for f in sqli_f for i in f.event_indices][:8],
            mitre=["T1190"],
            source="sqli",
        ))
    if "T1190" in mitre:
        h2_claims.append(_claim(
            ClaimPolarity.SUPPORT,
            "Mapping MITRE T1190 (Exploit Public-Facing Application)",
            weight=1.5,
            mitre=["T1190"],
            source="mitre",
        ))
    if not webish:
        h2_claims.append(_claim(
            ClaimPolarity.CONTRADICT,
            "Nessun detector SQLi/web exploit ha prodotto hit",
            weight=2.0,
            source="engine",
        ))
    # if strong malware without web, contradict
    if _has_kind(result, FindingKind.ASSEMBLY, FindingKind.MALWARE, FindingKind.YARA) and not webish:
        h2_claims.append(_claim(
            ClaimPolarity.CONTRADICT,
            "Segnali malware/assembly presenti senza indicatori web/SQLi",
            weight=1.2,
            source="engine",
        ))
    hyps.append(Hypothesis(
        kind=HypothesisKind.WEB_EXPLOIT,
        title="Infezione/abuso via web exploit o SQL injection",
        narrative="L'ingresso o la fase iniziale passa da applicazione esposta o query malevola.",
        claims=h2_claims,
        mitre_ids=[t for t in mitre if t.startswith("T1190") or t == "T1190"] or (["T1190"] if webish else []),
        attack_phases=["initial-access", "execution"],
        tags=["web", "sqli"],
    ))

    # --- H3: malware / assembly / in-memory ---
    mal_f = _findings(result, FindingKind.MALWARE, FindingKind.ASSEMBLY, FindingKind.YARA, FindingKind.HASH_IOC)
    h3_claims: list[Claim] = []
    if mal_f:
        h3_claims.append(_claim(
            ClaimPolarity.SUPPORT,
            f"Finding malware/assembly/YARA/hash: {len(mal_f)}",
            weight=2.3,
            evidence_refs=refs_for_findings(mal_f),
            event_indices=[i for f in mal_f for i in f.event_indices][:10],
            source="special",
        ))
    if any(h.get("detector") == "hash_ioc" for h in special):
        h3_claims.append(_claim(
            ClaimPolarity.SUPPORT,
            "Hash match su IOC locali del Knowledge Graph",
            weight=3.0,
            evidence_refs=refs_for_findings(_findings(result, FindingKind.HASH_IOC)),
            source="hash_ioc",
        ))
    if any(h.get("detector") == "yara" for h in special):
        h3_claims.append(_claim(
            ClaimPolarity.SUPPORT,
            "YARA locale ha matchato contenuto/process image",
            weight=2.2,
            evidence_refs=refs_for_findings(_findings(result, FindingKind.YARA)),
            source="yara",
        ))
    if any("Assembly" in str(h.get("title", "")) or "assembly" in str(h.get("category", "")) for h in special):
        h3_claims.append(_claim(
            ClaimPolarity.SUPPORT,
            "Indicatori di load .NET/assembly in-memory o proxy di compilazione",
            weight=2.0,
            mitre=["T1620", "T1059.001"],
            source="assembly",
        ))
    pe_hits = [h for h in special if h.get("detector") == "pe_triage"]
    if pe_hits:
        strong_pe = [h for h in pe_hits if str(h.get("severity", "")).lower() in {"high", "critical"} or (h.get("metadata") or {}).get("signals")]
        h3_claims.append(_claim(
            ClaimPolarity.SUPPORT,
            f"PE triage statico: {len(pe_hits)} report"
            + (f", segnali={sum(len((h.get('metadata') or {}).get('signals') or []) for h in pe_hits)}" if strong_pe else ""),
            weight=2.4 if strong_pe else 1.2,
            event_indices=[h.get("event_index") for h in pe_hits if h.get("event_index") is not None][:8],
            mitre=["T1027.002", "T1204"],
            source="pe_triage",
        ))
    if not mal_f and not any(h.get("detector") in {"yara", "hash_ioc", "assembly_malware", "pe_triage"} for h in special):
        h3_claims.append(_claim(
            ClaimPolarity.CONTRADICT,
            "Nessun segnale malware/YARA/hash/assembly/PE triage",
            weight=2.2,
            source="engine",
        ))
    hyps.append(Hypothesis(
        kind=HypothesisKind.MALWARE_EXECUTION,
        title="Esecuzione malware / payload assembly o hash noto",
        narrative="Il caso è dominato da payload, packing, reflection load, PE triage o hash IOC noti localmente.",
        claims=h3_claims,
        mitre_ids=[t for t in mitre if t.startswith(("T1620", "T1027", "T1055", "T1204", "T1127"))][:8],
        attack_phases=["execution", "defense-evasion"],
        tags=["malware", "assembly", "yara", "pe"],
    ))

    # --- H4: credential access ---
    cred_mitre = {t for t in mitre if t.startswith("T1003") or t in {"T1555", "T1555.003", "T1539"}}
    cred_hits = [h for h in special if "cred" in str(h.get("category", "")).lower() or "lsass" in str(h.get("title", "")).lower() or "mimikatz" in str(h.get("matched_token", "")).lower()]
    h4_claims: list[Claim] = []
    if cred_mitre or cred_hits:
        h4_claims.append(_claim(
            ClaimPolarity.SUPPORT,
            "Segnali di credential access / dumping / browser secrets",
            weight=2.8,
            mitre=sorted(cred_mitre) or ["T1003.001"],
            source="cred",
        ))
    else:
        h4_claims.append(_claim(
            ClaimPolarity.CONTRADICT,
            "Nessun indicatore forte di credential dumping",
            weight=1.8,
            source="engine",
        ))
    if seqs and not (cred_mitre or cred_hits):
        h4_claims.append(_claim(
            ClaimPolarity.CONTRADICT,
            "Le sequenze osservate non centrano tecniche di credential access",
            weight=1.0,
            source="sequence",
        ))
    hyps.append(Hypothesis(
        kind=HypothesisKind.CREDENTIAL_ACCESS,
        title="Obiettivo primario: credential access",
        narrative="L'attività punta a materiale di autenticazione (LSASS/browser/secrets) più che a semplice execution.",
        claims=h4_claims,
        mitre_ids=sorted(cred_mitre)[:8],
        attack_phases=["credential-access"],
        tags=["creds"],
    ))

    # --- H5: persistence-focused ---
    pers_beh = [b for b in behs if "persist" in str(b.get("type", "")).lower()]
    pers_mitre = {t for t in mitre if t.startswith(("T1053", "T1547"))}
    h5_claims: list[Claim] = []
    if pers_beh or pers_mitre:
        h5_claims.append(_claim(
            ClaimPolarity.SUPPORT,
            "Comportamenti/technique di persistenza (task/run key/schtasks)",
            weight=2.2,
            mitre=sorted(pers_mitre) or ["T1053.005"],
            event_indices=[i for b in pers_beh for i in (b.get("event_indices") or [])],
            source="persistence",
        ))
    else:
        h5_claims.append(_claim(
            ClaimPolarity.CONTRADICT,
            "Nessun segnale chiaro di persistenza",
            weight=1.5,
            source="engine",
        ))
    hyps.append(Hypothesis(
        kind=HypothesisKind.PERSISTENCE,
        title="Installazione di persistenza sull'host",
        narrative="L'attore cerca di mantenere l'accesso oltre la sessione corrente.",
        claims=h5_claims,
        mitre_ids=sorted(pers_mitre)[:6],
        attack_phases=["persistence"],
        tags=["persistence"],
    ))

    # --- H5b: AI-agent-mediated activity ---
    ai_hits = [h for h in special if h.get("detector") == "ai_agent_abuse"]
    ai_f = _findings(result, FindingKind.AI_AGENT) if hasattr(FindingKind, "AI_AGENT") else []
    h_ai_claims: list[Claim] = []
    if ai_hits or ai_f:
        high_ai = [h for h in ai_hits if str(h.get("severity", "")).lower() in {"high", "critical"}]
        h_ai_claims.append(_claim(
            ClaimPolarity.SUPPORT,
            f"Segnali AI-agent abuse: {len(ai_hits or ai_f)} hit"
            + (f" (high={len(high_ai)})" if high_ai else ""),
            weight=2.8 if high_ai else 2.0,
            event_indices=[h.get("event_index") for h in ai_hits if h.get("event_index") is not None][:10],
            evidence_refs=refs_for_findings(ai_f),
            mitre=["T1059", "T1204", "T1552"],
            source="ai_agent",
        ))
        if any(h.get("rule_id") == "ai-agent-parent-lolbin" for h in ai_hits):
            h_ai_claims.append(_claim(
                ClaimPolarity.SUPPORT,
                "Parent agent-like ha spawnato LOLBin/shell",
                weight=2.4,
                source="ai_agent",
                mitre=["T1059"],
            ))
        if any(h.get("rule_id") == "ai-agent-secret-touch" for h in ai_hits):
            h_ai_claims.append(_claim(
                ClaimPolarity.SUPPORT,
                "Processo agent-like ha toccato path secret/credential",
                weight=2.6,
                source="ai_agent",
                mitre=["T1552"],
            ))
        if any(h.get("rule_id") == "ai-agent-tool-loop" for h in ai_hits):
            h_ai_claims.append(_claim(
                ClaimPolarity.SUPPORT,
                "Burst multi-tool LOLBin dallo stesso parent (loop agentic-like)",
                weight=2.2,
                source="ai_agent",
            ))
    else:
        h_ai_claims.append(_claim(
            ClaimPolarity.CONTRADICT,
            "Nessun segnale di mediazione da agente AI / MCP / tool-call",
            weight=1.6,
            source="engine",
        ))
    # benign-dev contradict soft
    if risk < 40 and not any(str(h.get("severity", "")).lower() == "high" for h in ai_hits):
        h_ai_claims.append(_claim(
            ClaimPolarity.CONTRADICT,
            "Risk contenuto: possibile workflow dev/agent legittimo",
            weight=1.2,
            source="risk",
        ))
    hyps.append(Hypothesis(
        kind=HypothesisKind.AI_AGENT_MEDIATED,
        title="Attività mediata da agente AI / tool-calling",
        narrative=(
            "I segnali suggeriscono che l'esecuzione offensiva o la raccolta secret "
            "passi da un orchestratore agent-like (IDE/agent/MCP), non solo da malware classico."
        ),
        claims=h_ai_claims,
        mitre_ids=[t for t in mitre if t.startswith(("T1059", "T1204", "T1552", "T1106", "T1071"))][:8],
        attack_phases=["execution", "credential-access", "collection"],
        tags=["ai", "agent", "mcp"],
    ))

    # --- H6: benign admin / FP noise ---
    h6_claims: list[Claim] = []
    if risk < 35 and len(mitre) <= 2 and not any(h.get("detector") == "hash_ioc" for h in special):
        h6_claims.append(_claim(
            ClaimPolarity.SUPPORT,
            "Risk basso e pochi mapping MITRE: possibile attività amministrativa o rumore",
            weight=2.0,
            source="risk",
        ))
    if result.suppressed_hits:
        h6_claims.append(_claim(
            ClaimPolarity.SUPPORT,
            "Hit soppressi da allowlist/baseline contestuale",
            weight=1.8,
            source="allowlist",
        ))
    # strong contradict if high-severity specials
    if any(str(h.get("severity", "")).lower() in {"high", "critical"} for h in special):
        h6_claims.append(_claim(
            ClaimPolarity.CONTRADICT,
            "Detector speciali con severity HIGH/CRITICAL riducono l'ipotesi benigna",
            weight=2.6,
            source="special",
        ))
    if seqs:
        h6_claims.append(_claim(
            ClaimPolarity.CONTRADICT,
            "Sequenze multi-step ordinate sono atipiche per sola amministrazione routine",
            weight=2.0,
            source="sequence",
        ))
    if any(h.get("detector") == "hash_ioc" for h in special):
        h6_claims.append(_claim(
            ClaimPolarity.CONTRADICT,
            "Match hash su IOC in KG locale è fortemente anti-benign",
            weight=3.2,
            source="hash_ioc",
        ))
    if not h6_claims:
        h6_claims.append(_claim(
            ClaimPolarity.SUPPORT,
            "Ipotesi residuale di falsi positivi da valutare con baseline host/user",
            weight=0.8,
            source="engine",
        ))
    hyps.append(Hypothesis(
        kind=HypothesisKind.BENIGN_ADMIN,
        title="Attività benigna / amministrativa o falso positivo",
        narrative="I pattern possono spiegarsi con scripting legittimo, troubleshooting o detection rumorese.",
        claims=h6_claims,
        mitre_ids=[],
        attack_phases=[],
        tags=["benign", "fp"],
    ))

    # --- H7: insufficient data if sparse ---
    if result.events_parsed < 3 and len(result.findings) < 2:
        hyps.append(Hypothesis(
            kind=HypothesisKind.INSUFFICIENT_DATA,
            title="Dati insufficienti per diagnosi affidabile",
            narrative="Telemetria troppo scarsa: servono più eventi, netconn, parent chain completa.",
            claims=[
                _claim(ClaimPolarity.SUPPORT, f"Solo {result.events_parsed} eventi parsati", 2.5),
                _claim(ClaimPolarity.SUPPORT, f"Finding limitati: {len(result.findings)}", 1.5),
            ],
            tags=["data-gap"],
        ))

    # Attach missing evidence suggestions per hypothesis family
    _attach_missing(hyps, result)
    return hyps


def _attach_missing(hyps: list[Hypothesis], result: AnalysisResult) -> None:
    common = []
    # process tree completeness
    tree = result.forensic.process_tree if result.forensic else []
    if not tree:
        common.append(MissingEvidence(
            description="Process tree incompleto o assente (mancano ProcessGuid/ParentProcessGuid)",
            why_it_matters="Senza albero non si valida l'ordine causale delle sequenze",
            suggested_action="Ricollezionare Sysmon Event ID 1 con GUID e parent; allineare timeline",
            priority="high",
        ))
    # network
    has_net = any((i.get("type") in {"ip", "domain", "url"}) for i in (result.iocs or []))
    if not has_net:
        common.append(MissingEvidence(
            description="Nessuna evidenza di rete (DNS/IP/URL) nel case",
            why_it_matters="Serve a confermare C2/exfil vs attività locale",
            suggested_action="Aggiungere Sysmon 3/22 o log proxy/DNS per la finestra temporale",
            priority="high",
        ))
    # file hash of images
    if not any(h.get("detector") == "hash_ioc" for h in (result.special_hits or [])):
        common.append(MissingEvidence(
            description="Hash dei binari Image non matchati o non calcolati",
            why_it_matters="Il pivot su IOC KG/YARA su file conferma malware vs LOLBin living-off-the-land",
            suggested_action="Preservare i path Image e calcolare SHA256; importare IOC emergenti nel KG",
            priority="medium",
        ))
    # authentication context
    common.append(MissingEvidence(
        description="Baseline utente/host non fornita",
        why_it_matters="Distingue admin legittimo da account compromesso",
        suggested_action="Verificare se l'utente appare in change tickets / jump host abituali",
        priority="medium",
    ))

    for h in hyps:
        local = list(common)
        if h.kind == HypothesisKind.AI_AGENT_MEDIATED:
            local.append(MissingEvidence(
                description="Transcript/tool-call log dell'app agent (MCP/IDE/copilot)",
                why_it_matters="Conferma se l'esecuzione deriva da prompt injection o tool policy bypass",
                suggested_action="Estrarre log MCP/plugin, transcript agent e config tools nella stessa window",
                priority="high",
                related_hypothesis_ids=[h.hypothesis_id],
            ))
            local.append(MissingEvidence(
                description="Proxy/API gateway logs verso provider LLM",
                why_it_matters="Collega agent locale a canale AI e possibile exfil di contesto",
                suggested_action="Correlare DNS/HTTPS a api.openai.com/anthropic/ollama con PID agent",
                priority="medium",
                related_hypothesis_ids=[h.hypothesis_id],
            ))
        if h.kind == HypothesisKind.MALWARE_EXECUTION:
            local.append(MissingEvidence(
                description="Sample PE preservato per triage statico completo (imphash/imports)",
                why_it_matters="Conferma packer/injection imports oltre ai soli command line",
                suggested_action="Acquisire Image path e rieseguire PE triage / YARA su file",
                priority="medium",
                related_hypothesis_ids=[h.hypothesis_id],
            ))
        if h.kind == HypothesisKind.WEB_EXPLOIT:
            local.append(MissingEvidence(
                description="Log applicativi web / query SQL raw",
                why_it_matters="Conferma SQLi lato app oltre ai command line",
                suggested_action="Estrarre access/error log WAF/IIS/Apache nella stessa window",
                priority="high",
                related_hypothesis_ids=[h.hypothesis_id],
            ))
        if h.kind == HypothesisKind.CREDENTIAL_ACCESS:
            local.append(MissingEvidence(
                description="Eventi di accesso a LSASS / 4656 / Sysmon 10",
                why_it_matters="Distingue dump reale da stringhe rumorose",
                suggested_action="Cercare handle a lsass.exe e tool di dump nella timeline",
                priority="high",
                related_hypothesis_ids=[h.hypothesis_id],
            ))
        if h.kind == HypothesisKind.BENIGN_ADMIN:
            local.append(MissingEvidence(
                description="Ticket di change / approvazione scripting",
                why_it_matters="Supporta o confuta l'ipotesi benigna",
                suggested_action="Chiedere al team IT se l'attività era pianificata",
                priority="medium",
                related_hypothesis_ids=[h.hypothesis_id],
            ))
        h.missing_evidence = local[:6]
