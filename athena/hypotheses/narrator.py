"""Investigation Timeline Narrator + Attack Storyboard (evidence-anchored)."""

from __future__ import annotations

import re
from typing import Any

from athena.hypotheses.schema import NarrativeSegment, StoryboardStep
from athena.models.contracts import AnalysisResult

_PHASE_ORDER = [
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
    "unknown",
]

_TECH_PHASE_HINTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^T1190|^T1566|^T1133|^T1078", re.I), "initial-access"),
    (re.compile(r"^T1059|^T1204|^T1047|^T1106|^T1127|^T1620", re.I), "execution"),
    (re.compile(r"^T1547|^T1053|^T1136|^T1543|^T1505", re.I), "persistence"),
    (re.compile(r"^T1055|^T1027|^T1036|^T1112|^T1562|^T1218", re.I), "defense-evasion"),
    (re.compile(r"^T1003|^T1555|^T1558|^T1539", re.I), "credential-access"),
    (re.compile(r"^T1082|^T1083|^T1016|^T1057|^T1033", re.I), "discovery"),
    (re.compile(r"^T1021|^T1570|^T1550", re.I), "lateral-movement"),
    (re.compile(r"^T1005|^T1560|^T1113", re.I), "collection"),
    (re.compile(r"^T1071|^T1095|^T1105|^T1571|^T1573", re.I), "command-and-control"),
    (re.compile(r"^T1041|^T1048|^T1567", re.I), "exfiltration"),
    (re.compile(r"^T1486|^T1490|^T1489|^T1491", re.I), "impact"),
]

_SEQ_PHASE = [
    (re.compile(r"persist|schtask|run.?key|startup", re.I), "persistence"),
    (re.compile(r"lolbin|powershell|cmd|encoded|download|cradle", re.I), "execution"),
    (re.compile(r"c2|beacon|outbound|network|dns", re.I), "command-and-control"),
    (re.compile(r"cred|lsass|mimikatz|sam", re.I), "credential-access"),
    (re.compile(r"ransom|encrypt|shadow", re.I), "impact"),
    (re.compile(r"lateral|psexec|wmi|smb", re.I), "lateral-movement"),
]


def infer_phase(mitre_ids: list[str] | None = None, text: str = "") -> str:
    for mid in mitre_ids or []:
        for rx, phase in _TECH_PHASE_HINTS:
            if rx.search(str(mid)):
                return phase
    blob = text or ""
    for rx, phase in _SEQ_PHASE:
        if rx.search(blob):
            return phase
    return "unknown"


def _basename(path: str | None) -> str:
    if not path:
        return "?"
    p = str(path).replace("\\", "/")
    return p.split("/")[-1] or p


def _timeline_snippets(result: AnalysisResult, evs: list[int], limit: int = 4) -> list[str]:
    out: list[str] = []
    for te in (result.forensic.timeline if result.forensic else []) or []:
        if te.event_index in evs and (te.command_line or te.image):
            out.append(str(te.command_line or te.image)[:160])
        if len(out) >= limit:
            break
    return out


def build_storyboard(result: AnalysisResult) -> list[StoryboardStep]:
    steps: list[StoryboardStep] = []
    for seq in (result.multi_event or {}).get("sequences") or []:
        title = str(seq.get("type") or seq.get("id") or "Sequence")
        mitre = [str(m) for m in (seq.get("mitre") or [])]
        phase = infer_phase(mitre, title + " " + str(seq.get("description") or ""))
        evs = [int(i) for i in (seq.get("event_indices") or []) if isinstance(i, int) or str(i).lstrip("-").isdigit()]
        conf = 0.85 if str(seq.get("severity", "")).lower() in {"high", "critical"} else 0.7
        steps.append(StoryboardStep(order=0, phase=phase, title=title, description=str(seq.get("description") or ""), mitre_ids=mitre, event_indices=evs, confidence=conf, raw_snippets=_timeline_snippets(result, evs), source="sequence"))
    for beh in (result.multi_event or {}).get("behaviors") or []:
        title = str(beh.get("type") or beh.get("id") or "Behavior")
        mitre = [str(m) for m in (beh.get("mitre") or [])]
        phase = infer_phase(mitre, title + " " + str(beh.get("details") or ""))
        evs = [int(i) for i in (beh.get("event_indices") or []) if isinstance(i, int) or str(i).lstrip("-").isdigit()]
        steps.append(StoryboardStep(order=0, phase=phase, title=title, description=str(beh.get("details") or ""), mitre_ids=mitre, event_indices=evs, confidence=0.72, raw_snippets=_timeline_snippets(result, evs, 3), source="behavior"))
    covered = {m for s in steps for m in s.mitre_ids}
    for m in result.mitre_mappings or []:
        tid = str(m.technique_id)
        if tid in covered:
            continue
        phase = infer_phase([tid], m.name or "")
        evs = [int(e.event_index) for e in result.evidence if e.evidence_id in (m.evidence_refs or []) and e.event_index is not None]
        steps.append(StoryboardStep(order=0, phase=phase, title=f"{tid} ? {m.name}", description=(m.description or "")[:240], mitre_ids=[tid], event_indices=sorted(set(evs))[:10], evidence_refs=list(m.evidence_refs or [])[:8], confidence=float(m.confidence or 0.5), source="mitre"))
    for h in result.special_hits or []:
        title = str(h.get("title") or h.get("rule_id") or h.get("detector") or "Special")
        mitre = [str(x) for x in (h.get("mitre") or [])]
        phase = infer_phase(mitre, title + " " + str(h.get("category") or ""))
        idx = h.get("event_index")
        evs = [int(idx)] if idx is not None else []
        snip = h.get("snippet") or h.get("matched_token") or ""
        steps.append(StoryboardStep(order=0, phase=phase, title=title, description=str(snip)[:200], mitre_ids=mitre, event_indices=evs, confidence=float(h.get("confidence") or 0.6), raw_snippets=[str(snip)[:160]] if snip else [], source="detector"))
    def phase_key(s: StoryboardStep):
        try:
            pi = _PHASE_ORDER.index(s.phase)
        except ValueError:
            pi = len(_PHASE_ORDER)
        return (pi, -int(s.confidence * 100))
    steps.sort(key=phase_key)
    timeline = (result.forensic.timeline if result.forensic else []) or []
    if timeline and not any(s.phase == "initial-access" for s in steps):
        first = timeline[0]
        steps.insert(0, StoryboardStep(order=0, phase="initial-access", title=f"Observed start: {_basename(first.image)}", description=f"user={first.user or 'n/d'} ? first timeline event", event_indices=[first.event_index], confidence=0.4, raw_snippets=[str(first.command_line or first.image or "")[:160]], source="timeline"))
    for i, s in enumerate(steps, start=1):
        s.order = i
    return steps[:16]


def build_narrative(
    result: AnalysisResult, storyboard: list[StoryboardStep] | None = None
) -> list[NarrativeSegment]:
    board = storyboard if storyboard is not None else build_storyboard(result)
    timeline = (result.forensic.timeline if result.forensic else []) or []
    ts_by_idx = {t.event_index: t.timestamp for t in timeline}
    segments: list[NarrativeSegment] = []
    if not board:
        segments.append(NarrativeSegment(order=1, phase="unknown", text="Telemetria insufficiente per ricostruire una catena offensiva coerente.", anchored=False))
        return segments
    phases = []
    for s in board:
        if s.phase not in phases and s.phase != "unknown":
            phases.append(s.phase)
    chain = " -> ".join(phases) if phases else "attivita non classificata"
    lead_events = sorted({i for s in board for i in s.event_indices})[:12]
    opener_ts = ts_by_idx.get(lead_events[0]) if lead_events else None
    segments.append(NarrativeSegment(
        order=1, phase="overview", timestamp=opener_ts,
        text=(f"L'attivita osservata suggerisce una catena composta da {chain}. "
              f"La ricostruzione e basata su {len(board)} blocchi evidence-anchored "
              f"(sequenze, comportamenti, technique MITRE e detector), non su una summary LLM."),
        event_indices=lead_events[:6],
        mitre_ids=sorted({m for s in board for m in s.mitre_ids})[:10],
        anchored=bool(lead_events),
    ))
    for s in board:
        ts = None
        for idx in s.event_indices:
            if idx in ts_by_idx and ts_by_idx[idx]:
                ts = ts_by_idx[idx]
                break
        ev_label = ", ".join(f"#{i}" for i in s.event_indices[:6]) or "n/d"
        mitre_label = ", ".join(s.mitre_ids[:4]) if s.mitre_ids else "n/d"
        snip = f" Snippet: `{s.raw_snippets[0][:100]}`." if s.raw_snippets else ""
        text = (f"Fase «{s.phase}»: {s.title}. Supportata dagli eventi [{ev_label}] "
                f"(MITRE {mitre_label}, conf={s.confidence:.2f}, fonte={s.source}).{snip}")
        if s.description:
            text += f" Dettaglio: {s.description[:180]}"
        segments.append(NarrativeSegment(
            order=len(segments)+1, phase=s.phase, timestamp=ts, text=text,
            event_indices=list(s.event_indices), mitre_ids=list(s.mitre_ids),
            anchored=bool(s.event_indices), source_step=s.order,
        ))
    if board:
        start = board[0]
        segments.append(NarrativeSegment(
            order=len(segments)+1, phase="synthesis",
            text=(f"L'evento che avvia la catena osservabile e legato a «{start.title}» "
                  f"(eventi {start.event_indices or 'n/d'}). "
                  "Validare i nodi pivot con il what-if counterfactual prima di chiudere il case."),
            event_indices=list(start.event_indices), mitre_ids=list(start.mitre_ids),
            anchored=bool(start.event_indices),
        ))
    return segments


def storyboard_ascii(steps: list[StoryboardStep] | list[dict]) -> str:
    lines = []
    for i, s in enumerate(steps):
        if isinstance(s, dict):
            phase, title = s.get("phase"), s.get("title")
            mitre, conf = s.get("mitre_ids") or [], s.get("confidence")
            evs = s.get("event_indices") or []
        else:
            phase, title, mitre, conf, evs = s.phase, s.title, s.mitre_ids, s.confidence, s.event_indices
        lines.append(f"[{phase}] {title}")
        lines.append(f"   MITRE={','.join(mitre) or '-'}  conf={float(conf or 0):.2f}  events={evs}")
        if i < len(steps) - 1:
            lines.append("     |")
            lines.append("     v")
    return "\n".join(lines)
