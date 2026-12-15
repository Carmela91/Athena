import json
import os
import tempfile
from pathlib import Path

import streamlit as st

from athena.models.contracts import AnalysisRequest, Intent
from athena.orchestrator.orchestrator import Orchestrator
from athena.report.generator import ReportGenerator
from athena.hypotheses.whatif import what_if_from_diagnosis_dict

st.set_page_config(
    page_title="ATHENA DFIR",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
<style>
    .stApp { background-color: #070a0f; color: #e8f7ff; }
    .athena-title {
        font-size: 3.2rem; font-weight: 800; letter-spacing: 6px; text-align: center;
        background: linear-gradient(90deg, #00f5ff, #7a5cff, #00f5ff);
        -webkit-background-clip: text; -webkit-text-fill-color: transparent;
        margin-bottom: 0.2rem;
    }
    .subtitle { text-align:center; color:#7ad7ff; letter-spacing:2px; margin-bottom:1rem; }
    .status-box {
        background: rgba(0,245,255,0.08); border:1px solid #1ec8e0; border-radius:8px;
        padding:0.55rem 0.8rem; margin:0.35rem 0; color:#b8f4ff; font-size:0.92rem;
    }
    .finding-card {
        border-left: 3px solid #00f5ff; background: rgba(0,30,40,0.55);
        padding: 0.75rem 1rem; margin: 0.4rem 0; border-radius: 6px;
    }
    .cp-section { margin: 0 0 12px 0; padding: 0; }
    .cp-section-title {
        font-size: 0.72rem; letter-spacing: 0.12em; text-transform: uppercase;
        color: #7ad7ff; margin: 0 0 8px 0; font-weight: 700;
    }
    .cp-divider {
        border: none; border-top: 1px solid rgba(30,200,224,0.25); margin: 12px 0;
    }
    .cp-badges { display: flex; flex-wrap: wrap; gap: 8px; margin: 0 0 12px 0; }
    .cp-badge {
        display: inline-flex; align-items: center; gap: 6px;
        padding: 6px 10px; border-radius: 999px;
        border: 1px solid rgba(30,200,224,0.45);
        background: rgba(0,245,255,0.08); color: #b8f4ff;
        font-size: 0.78rem; line-height: 1.2; white-space: nowrap;
    }
    .cp-badge .dot {
        width: 7px; height: 7px; border-radius: 50%; background: #00f5ff;
        box-shadow: 0 0 6px rgba(0,245,255,0.7); flex-shrink: 0;
    }
    .cp-badge.off {
        opacity: 0.45; border-color: rgba(120,140,160,0.35);
        background: rgba(20,30,40,0.5);
    }
    .cp-badge.off .dot { background: #6a7a88; box-shadow: none; }
    .cp-pulse { display: flex; flex-direction: column; gap: 8px; margin: 0 0 4px 0; }
    .cp-pulse-row {
        display: grid; grid-template-columns: 10px 1fr auto; gap: 10px;
        align-items: center; padding: 8px 10px; border-radius: 8px;
        border: 1px solid rgba(30,200,224,0.22); background: rgba(0,245,255,0.05);
        min-height: 36px;
    }
    .cp-pulse-row .dot {
        width: 8px; height: 8px; border-radius: 50%; background: #00f5ff;
        box-shadow: 0 0 6px rgba(0,245,255,0.65);
    }
    .cp-pulse-row .label { color: #9edfff; font-size: 0.82rem; line-height: 1.25; }
    .cp-pulse-row .value {
        color: #e8f7ff; font-size: 0.82rem; font-weight: 600; text-align: right;
        font-variant-numeric: tabular-nums;
    }
    .cp-settings-hint {
        color: #7ad7ff; font-size: 0.78rem; margin: 0 0 8px 0; line-height: 1.35;
    }
    section[data-testid="stSidebar"] div[data-testid="stCheckbox"] {
        padding-top: 4px !important; padding-bottom: 4px !important;
    }
    section[data-testid="stSidebar"] .element-container:has([data-testid="stCheckbox"]),
    section[data-testid="stSidebar"] .element-container:has([role="switch"]) {
        margin-bottom: 8px !important; margin-top: 4px !important;
    }
    section[data-testid="stSidebar"] .stCaption {
        margin-top: 2px !important; margin-bottom: 10px !important; line-height: 1.35 !important;
    }
    section[data-testid="stSidebar"] hr { margin: 12px 0 !important; }
    section[data-testid="stSidebar"] h3 { margin-top: 4px !important; margin-bottom: 12px !important; }
    .dx-contrib-bar-wrap {
        margin: 6px 0 10px 0; padding: 10px 12px; border-radius: 8px;
        background: rgba(0,20,30,0.55); border: 1px solid rgba(30,200,224,0.2);
    }
    .dx-contrib-row {
        display: grid; grid-template-columns: 56px 1fr; gap: 10px;
        align-items: center; margin: 6px 0; font-size: 0.85rem;
    }
    .dx-contrib-sign { font-weight: 700; font-variant-numeric: tabular-nums; }
    .dx-contrib-sign.pos { color: #3dffb5; }
    .dx-contrib-sign.neg { color: #ff7b8a; }
    .dx-contrib-track {
        height: 8px; border-radius: 999px; background: rgba(255,255,255,0.08); overflow: hidden;
    }
    .dx-contrib-fill { height: 100%; border-radius: 999px; }
    .dx-contrib-fill.pos { background: linear-gradient(90deg, #1ec8e0, #3dffb5); }
    .dx-contrib-fill.neg { background: linear-gradient(90deg, #ff7b8a, #ff4d6d); }
    .dx-contrib-label { color: #c9e9f7; margin-top: 2px; font-size: 0.78rem; }
    .story-card {
        border: 1px solid rgba(30,200,224,0.28); background: rgba(0,30,40,0.45);
        border-radius: 10px; padding: 12px 14px; margin: 0;
    }
    .story-phase {
        display: inline-block; font-size: 0.72rem; letter-spacing: 0.08em;
        text-transform: uppercase; color: #00f5ff; border: 1px solid rgba(0,245,255,0.35);
        border-radius: 999px; padding: 3px 8px; margin-bottom: 8px;
    }
    .story-arrow { text-align: center; color: #00f5ff; font-size: 1.25rem; margin: 6px 0; line-height: 1; }
    .sim-card {
        border-left: 3px solid #7a5cff; background: rgba(40,20,70,0.35);
        border-radius: 8px; padding: 10px 12px; margin: 8px 0;
    }
    .sim-pct { font-size: 1.35rem; font-weight: 800; color: #cbb6ff; margin-right: 8px; }
    .narr-seg {
        border-left: 3px solid rgba(0,245,255,0.5); padding: 8px 12px; margin: 8px 0;
        background: rgba(0,30,40,0.35); border-radius: 0 8px 8px 0;
    }
</style>
""",
    unsafe_allow_html=True,
)

st.markdown('<div class="athena-title">ATHENA</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="subtitle">LOCAL DFIR · SOC · THREAT INTEL COPILOT</div>',
    unsafe_allow_html=True,
)


@st.cache_resource
def get_orchestrator():
    return Orchestrator()



orch = get_orchestrator()
kg_stats = orch.kg.stats()
tech_n = len(getattr(orch.kg, "techniques", {}) or {})
rules_n = len(getattr(orch.correlator, "rules", []) or [])
try:
    from athena.engines.soc.detectors.yara_scan import YaraDetector
    _yi = YaraDetector().info()
    _yara_label = f"{_yi.get('status')} · {len(_yi.get('rule_files') or [])} rules"
except Exception:
    _yara_label = "n/d"
try:
    _hn = sum(
        1
        for n in orch.kg.iter_iocs()
        if (n.get("properties") or {}).get("type") in {"md5", "sha1", "sha256"}
    )
except Exception:
    _hn = 0
try:
    from athena.knowledge.case_memory import CaseMemory as _CM
    _mc = len(_CM(orch.kg).list_cases(limit=500))
except Exception:
    _mc = 0

with st.sidebar:
    st.markdown("### Control Panel")

    st.markdown(
        '<div class="cp-section"><div class="cp-section-title">Pulse</div>'
        '<div class="cp-pulse">'
        f'<div class="cp-pulse-row"><span class="dot"></span><span class="label">Knowledge Graph</span>'
        f'<span class="value">{kg_stats.get("node_count", 0)} n · {kg_stats.get("edge_count", 0)} e</span></div>'
        f'<div class="cp-pulse-row"><span class="dot"></span><span class="label">MITRE techniques</span>'
        f'<span class="value">{tech_n}</span></div>'
        f'<div class="cp-pulse-row"><span class="dot"></span><span class="label">Detection rules</span>'
        f'<span class="value">{rules_n}</span></div>'
        f'<div class="cp-pulse-row"><span class="dot"></span><span class="label">YARA</span>'
        f'<span class="value">{_yara_label}</span></div>'
        f'<div class="cp-pulse-row"><span class="dot"></span><span class="label">Hash IOC in KG</span>'
        f'<span class="value">{_hn}</span></div>'
        f'<div class="cp-pulse-row"><span class="dot"></span><span class="label">CTI memory cases</span>'
        f'<span class="value">{_mc}</span></div>'
        "</div></div>",
        unsafe_allow_html=True,
    )

    st.markdown('<hr class="cp-divider" />', unsafe_allow_html=True)

    st.markdown(
        '<div class="cp-section"><div class="cp-section-title">Motori attivi</div></div>',
        unsafe_allow_html=True,
    )
    _badge_slot = st.empty()

    st.markdown('<hr class="cp-divider" />', unsafe_allow_html=True)

    st.markdown(
        '<div class="cp-section"><div class="cp-section-title">Analysis Settings</div>'
        '<div class="cp-settings-hint">I toggle controllano la pipeline. Il risk score resta deterministico.</div></div>',
        unsafe_allow_html=True,
    )

    enable_llm = st.toggle("LLM narrative (Ollama)", value=True, key="cp_llm")
    st.caption("Solo narrativa validata — non altera risk/MITRE.")

    enable_diagnosis = st.toggle("Differential Diagnosis (DDX)", value=True, key="cp_dx")
    st.caption("Ipotesi concorrenti, contribution, what-if, graph.")

    enable_memory = st.toggle("Local CTI Memory", value=True, key="cp_mem")
    st.caption("Fingerprint case + similarita cross-case sul KG.")

    persist_memory = st.toggle("Persist case in memory", value=True, key="cp_mem_persist")
    st.caption("Salva il fingerprint dopo ogni analisi.")

    enable_special = st.toggle("Special detectors (SQLi/assembly)", value=True, key="cp_special")
    enable_yara = st.toggle("YARA local scan", value=True, key="cp_yara")
    enable_hash_ioc = st.toggle("Hash IOC match (KG)", value=True, key="cp_hash")

    def _badge(label: str, on: bool) -> str:
        cls = "cp-badge" if on else "cp-badge off"
        return f'<span class="{cls}"><span class="dot"></span>{label}</span>'

    _badge_slot.markdown(
        '<div class="cp-badges">'
        + _badge("Correlation", True)
        + _badge("DDX", enable_diagnosis)
        + _badge("CTI Memory", enable_memory)
        + _badge("Special", enable_special)
        + _badge("YARA", enable_yara)
        + _badge("Hash IOC", enable_hash_ioc)
        + _badge("LLM", enable_llm)
        + "</div>",
        unsafe_allow_html=True,
    )

    st.markdown('<hr class="cp-divider" />', unsafe_allow_html=True)
    st.markdown(
        '<div class="cp-section"><div class="cp-section-title">Investigation mode</div>'
        '<div class="cp-settings-hint">Timeline · Process tree · Evidence refs · IOC · Graph paths · Storyboard</div></div>',
        unsafe_allow_html=True,
    )


tab_case, tab_dx, tab_wb, tab_mitre, tab_kg, tab_info = st.tabs(["CASE / LOG", "DIAGNOSI", "WORKBENCH", "MITRE / IOC", "KNOWLEDGE GRAPH", "METODO"])


def _render_process_tree(nodes, depth=0):
    for n in nodes or []:
        if isinstance(n, dict):
            img = n.get("image") or "?"
            idx = n.get("event_index")
            cmd = (n.get("command_line") or "")[:100]
            children = n.get("children") or []
        else:
            img = n.image or "?"
            idx = n.event_index
            cmd = (n.command_line or "")[:100]
            children = n.children or []
        pad = "&nbsp;" * (depth * 4)
        st.markdown(f"{pad}• **event#{idx}** `{Path(str(img)).name if img else '?'}` — `{cmd}`", unsafe_allow_html=True)
        if children:
            _render_process_tree(children, depth + 1)




def _contrib_bars_html(contributions: list, limit: int = 8) -> str:
    if not contributions:
        return ""
    items = sorted(
        contributions,
        key=lambda c: abs(float(c.get("weight") or 0)),
        reverse=True,
    )[:limit]
    max_w = max((abs(float(c.get("weight") or 0)) for c in items), default=1) or 1
    rows = []
    for c in items:
        w = float(c.get("weight") or 0)
        pos = c.get("polarity") == "support"
        pct = min(100.0, (abs(w) / max_w) * 100.0)
        sign = f"+{w:.2f}" if pos else f"-{w:.2f}"
        cls = "pos" if pos else "neg"
        stmt = str(c.get("statement") or "")[:90]
        delta = c.get("delta_if_removed")
        delta_s = ""
        if isinstance(delta, (int, float)):
            delta_s = f" · delta-if-removed {delta:+.3f}"
        rows.append(
            f'<div class="dx-contrib-row">'
            f'<div class="dx-contrib-sign {cls}">{sign}</div>'
            f'<div><div class="dx-contrib-track">'
            f'<div class="dx-contrib-fill {cls}" style="width:{pct:.1f}%"></div></div>'
            f'<div class="dx-contrib-label">{stmt}{delta_s}</div></div></div>'
        )
    return '<div class="dx-contrib-bar-wrap">' + "".join(rows) + "</div>"


def _story_card_html(step: dict) -> str:
    phase = step.get("phase") or "unknown"
    title = step.get("title") or ""
    conf = float(step.get("confidence") or 0)
    mitre = ", ".join(step.get("mitre_ids") or []) or "-"
    evs = step.get("event_indices") or []
    src = step.get("source") or ""
    snip = ""
    if step.get("raw_snippets"):
        snip = (
            '<div style="margin-top:8px;color:#9edfff;font-size:0.8rem;">snippet: '
            + str(step["raw_snippets"][0])[:140]
            + "</div>"
        )
    return (
        f'<div class="story-card">'
        f'<div class="story-phase">{phase}</div>'
        f'<div style="font-weight:700;margin-bottom:6px;">{title}</div>'
        f'<div style="color:#9edfff;font-size:0.82rem;">'
        f"MITRE <code>{mitre}</code> · conf={conf:.2f} · events={evs} · src={src}</div>"
        f"{snip}</div>"
    )


def _sim_card_html(sim: dict) -> str:
    pct = sim.get("similarity_pct") or 0
    title = sim.get("name") or sim.get("source_file") or sim.get("case_id") or "case"
    why = "; ".join((sim.get("reasons") or [])[:2]) or "pattern match"
    hash_m = " · HASH MATCH" if sim.get("exact_hash_match") else ""
    return (
        f'<div class="sim-card"><span class="sim-pct">{pct}%</span>'
        f"<strong>{title}</strong>{hash_m}"
        f'<div style="margin-top:6px;color:#c9e9f7;font-size:0.85rem;">{why}</div></div>'
    )


def _show_result(result: dict):
    if result.get("status") == "error":
        st.error(result.get("error") or "Errore analisi")
        return

    risk = result.get("risk") or {}
    expl = result.get("explainability") or {}
    findings = result.get("findings") or []
    evidence = result.get("evidence") or []
    forensic = result.get("forensic") or {}
    graph = result.get("graph") or {}
    iocs = result.get("iocs") or []
    suggestions = result.get("mitre_suggestions") or []
    narrative = expl.get("narrative") or {}

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Eventi", result.get("events_parsed", 0))
    c2.metric("Findings", len(findings))
    c3.metric("MITRE", len(suggestions))
    c4.metric("IOC", len(iocs))
    c5.metric("Rischio", f"{risk.get('level', expl.get('risk_level', 'n/a'))} ({risk.get('score', 0)})")

    st.markdown("### Summary")
    st.info(result.get("summary") or expl.get("raw") or "N/A")

    if narrative.get("summary"):
        with st.expander("Narrative LLM (validata)"):
            st.write(narrative.get("summary"))
            st.caption(narrative.get("risk_commentary") or "")
            if narrative.get("investigator_actions"):
                st.markdown("**Azioni investigator**")
                for a in narrative["investigator_actions"]:
                    st.write(f"- {a}")
            if narrative.get("forensic_notes"):
                st.markdown("**Note forensi**")
                for n in narrative["forensic_notes"]:
                    st.write(f"- {n}")
            if narrative.get("residual_questions"):
                st.markdown("**Domande residue**")
                for q in narrative["residual_questions"]:
                    st.write(f"- {q}")
            st.caption(
                f"validated={narrative.get('validated')} model={narrative.get('model')} err={narrative.get('error')}"
            )

    left, right = st.columns([1.2, 1])
    with left:
        st.markdown("### Findings + evidence")
        if not findings:
            st.write("Nessun finding")
        for f in findings:
            kind = f.get("kind")
            title = f.get("title")
            sev = str(f.get("severity", "")).upper()
            conf = f.get("confidence", 0)
            refs = f.get("evidence_refs") or []
            st.markdown(
                f'<div class="finding-card"><b>[{kind}]</b> {title}<br/>'
                f"severity={sev} · conf={conf:.2f} · mitre={', '.join(f.get('mitre_ids') or [])}<br/>"
                f"evidence_refs: {', '.join(refs[:6])}</div>",
                unsafe_allow_html=True,
            )
            with st.expander(f"Dettaglio {f.get('finding_id')}"):
                st.write(f.get("description") or "")
                st.json(
                    {
                        "event_indices": f.get("event_indices"),
                        "tags": f.get("tags"),
                        "metadata": f.get("metadata"),
                    }
                )
                # resolve evidence
                ref_set = set(refs)
                linked = [e for e in evidence if e.get("evidence_id") in ref_set]
                if linked:
                    st.caption("Evidence collegate")
                    st.json(linked)

        st.markdown("### Technique MITRE")
        for tech in suggestions:
            with st.expander(
                f"{tech.get('id')} — {tech.get('name')} (conf={float(tech.get('confidence') or 0):.2f})"
            ):
                st.write((tech.get("description") or "")[:600])
                if tech.get("evidence"):
                    st.json(tech["evidence"])

    with right:
        
        special = result.get("special_hits") or []
        if special:
            st.markdown("### SQLi / Assembly / YARA / Hash IOC detections")
            st.caption("Detector specializzati + YARA locale opzionale + hash match su KG IOC (no cloud)")
            st.dataframe(
                [
                    {
                        "detector": h.get("detector"),
                        "rule": h.get("rule_id"),
                        "title": h.get("title"),
                        "severity": h.get("severity"),
                        "confidence": h.get("confidence"),
                        "event": h.get("event_index"),
                        "token": h.get("matched_token"),
                        "mitre": ", ".join(h.get("mitre") or []),
                    }
                    for h in special
                ],
                use_container_width=True,
                hide_index=True,
            )

    st.markdown("### Attack chain")
    chain = forensic.get("attack_chain") or []
    st.code(" → ".join(chain) if chain else "n/d")

    multi = result.get("multi_event") or {}
    if multi.get("sequences"):
        st.markdown("### Sequenze (tree/timeline)")
        for s in multi["sequences"]:
            st.warning(f"{s.get('type')} [{s.get('severity')}] — eventi {s.get('event_indices')}")
            st.caption(s.get("description") or "")

    if multi.get("behaviors"):
        st.markdown("### Comportamenti")
        for b in multi["behaviors"]:
            st.write(f"**{b.get('type')}** ({b.get('severity')}) — {b.get('details')}")

    st.markdown("### IOC estratti")
    if iocs:
        st.dataframe(iocs, use_container_width=True, hide_index=True)
    else:
        st.caption("Nessun IOC")

    if risk.get("breakdown"):
        with st.expander("Risk breakdown deterministico"):
            st.json(risk["breakdown"])

    st.markdown("### Timeline forense")
    timeline = forensic.get("timeline") or []
    if timeline:
        st.dataframe(timeline, use_container_width=True, hide_index=True, height=280)
    else:
        st.caption("Timeline vuota")

    st.markdown("### Process tree")
    tree = forensic.get("process_tree") or []
    if tree:
        _render_process_tree(tree)
        with st.expander("Process tree JSON"):
            st.json(tree)
    else:
        st.caption("Nessun process GUID correlabile")

    st.markdown("### Knowledge graph context")
    g1, g2, g3 = st.columns(3)
    g1.metric("KG nodes", graph.get("node_count", 0))
    g2.metric("KG edges", graph.get("edge_count", 0))
    g3.metric("Paths", len(graph.get("paths") or []))
    if graph.get("paths"):
        with st.expander("Graph paths"):
            for p in graph["paths"][:25]:
                st.code(" → ".join(p))
    if graph.get("detection_rules"):
        with st.expander("Detection rules collegate"):
            st.json(graph["detection_rules"][:30])
    if graph.get("related_iocs"):
        with st.expander("IOC nel grafo"):
            st.json(graph["related_iocs"][:30])

    st.markdown("### Evidence catalog")
    if evidence:
        st.dataframe(evidence, use_container_width=True, hide_index=True, height=240)
    else:
        st.caption("Nessuna evidence")

    st.markdown("---")
    gen = ReportGenerator()
    md = gen.generate_markdown(result)
    st.download_button(
        "📄 Scarica report Markdown DFIR",
        data=md,
        file_name="athena_dfir_report.md",
        mime="text/markdown",
        use_container_width=True,
    )
    st.download_button(
        "🧾 Scarica case JSON",
        data=json.dumps(result, ensure_ascii=False, indent=2, default=str),
        file_name="athena_case.json",
        mime="application/json",
        use_container_width=True,
    )

    # STIX export
    try:
        from athena.export.stix_export import build_stix_bundle
        stix_bundle = build_stix_bundle(result)
        st.download_button(
            "📦 Scarica bundle STIX 2.1",
            data=json.dumps(stix_bundle, ensure_ascii=False, indent=2),
            file_name="athena_case.stix.json",
            mime="application/json",
            use_container_width=True,
        )
    except Exception as _e:
        st.caption(f"STIX export non disponibile: {_e}")


with tab_case:
    st.markdown("#### Carica telemetria (Sysmon JSON/XML) per case forense")
    uploaded = st.file_uploader("File case", type=["json", "xml"])
    col_a, col_b = st.columns([1, 1])
    with col_a:
        run = st.button("▶️ AVVIA ANALISI DFIR", type="primary", use_container_width=True)
    with col_b:
        demo = st.button("🧪 Demo test_advanced.json", use_container_width=True)

    if demo:
        demo_path = Path(__file__).resolve().parent / "test_advanced.json"
        if not demo_path.exists():
            st.error("test_advanced.json non trovato")
        else:
            with st.spinner("Analisi demo..."):
                req = AnalysisRequest(
                    intent=Intent.ANALYZE_LOGS,
                    raw_input=str(demo_path),
                    options={
                        "enable_llm": enable_llm,
                        "enable_diagnosis": enable_diagnosis,
                        "enable_memory": enable_memory,
                        "persist_memory": persist_memory,
                        "enable_special": enable_special,
                        "enable_yara": enable_yara,
                        "enable_hash_ioc": enable_hash_ioc,
                    },
                )
                result_obj = orch.run(req)
                result = result_obj.to_legacy_dict()
                st.session_state["last_result"] = result

    if run and uploaded is not None:
        if uploaded.size > 50 * 1024 * 1024:
            st.error("File troppo grande (max 50 MB)")
        else:
            suffix = ".xml" if uploaded.name.lower().endswith(".xml") else ".json"
            with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
                tmp.write(uploaded.getvalue())
                tmp_path = tmp.name
            try:
                with st.spinner("Pipeline: parse → correlate → KG → explain → LLM..."):
                    req = AnalysisRequest(
                        intent=Intent.ANALYZE_LOGS,
                        raw_input=tmp_path,
                        options={
                        "enable_llm": enable_llm,
                        "enable_diagnosis": enable_diagnosis,
                        "enable_memory": enable_memory,
                        "persist_memory": persist_memory,
                        "enable_special": enable_special,
                        "enable_yara": enable_yara,
                        "enable_hash_ioc": enable_hash_ioc,
                    },
                    )
                    result_obj = orch.run(req)
                    result = result_obj.to_legacy_dict()
                    # restore original filename in report
                    result["file"] = uploaded.name
                    result["source_file"] = uploaded.name
                    st.session_state["last_result"] = result
            finally:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    if st.session_state.get("last_result"):
        _show_result(st.session_state["last_result"])


with tab_dx:
    st.markdown("#### Evidence-based Differential Diagnosis")
    st.caption(
        "Ipotesi concorrenti, contribution +/-, what-if interattivo, grafo DDX, "
        "storyboard, narrativa evidence-anchored, hunt assistant. "
        "Confidenze deterministiche senza LLM."
    )
    res = st.session_state.get("last_result")
    if not res:
        st.info("Esegui prima un'analisi nella tab CASE / LOG")
    else:
        dx = res.get("diagnosis") or {}
        hyps = dx.get("hypotheses") or []
        if not hyps:
            st.warning("Nessuna diagnosis nel risultato. Re-esegui l'analisi.")
        else:
            lead = next(
                (h for h in hyps if h.get("hypothesis_id") == dx.get("leading_hypothesis_id")),
                hyps[0],
            )
            pivots = dx.get("pivot_claims") or []
            gstats = (dx.get("diagnosis_graph") or {}).get("stats") or {}
            sims_top = dx.get("similar_cases") or []
            c1, c2, c3, c4, c5 = st.columns(5)
            c1.metric("Ipotesi", len(hyps))
            c2.metric("Guida conf", f"{float(lead.get('confidence') or 0):.2f}")
            c3.metric("Pivot claims", len(pivots))
            c4.metric("DDX nodes", gstats.get("node_count", 0))
            top_sim = sims_top[0].get("similarity_pct") if sims_top else 0
            c5.metric("Top similarity", f"{top_sim}%")

            st.markdown(f"**Ipotesi guida:** {lead.get('title')}")
            st.write(lead.get("narrative") or "")

            sub_rank, sub_whatif, sub_graph, sub_story, sub_hunt, sub_mem = st.tabs(["Ranking + Contribution", "What-If Counterfactual", "DDX Graph", "Storyboard + Narrativa", "Hunt + Next steps", "CTI Memory"])

            with sub_rank:
                st.dataframe(
                    [
                        {
                            "rank": h.get("rank"),
                            "confidence": h.get("confidence"),
                            "kind": h.get("kind"),
                            "title": h.get("title"),
                            "support": h.get("support_score"),
                            "contradict": h.get("contradict_score"),
                            "resilient": (h.get("counterfactual") or {}).get("chain_resilient"),
                        }
                        for h in hyps
                    ],
                    use_container_width=True,
                    hide_index=True,
                )

                st.markdown("### Confidence Explainability (+ / -)")
                st.caption(
                    "Ogni riga e un claim. delta_if_removed = leave-one-out sullo stesso scorer deterministico."
                )
                breakdowns = dx.get("contribution_breakdowns") or []
                if not breakdowns:
                    # fallback from hyp.contribution_breakdown
                    breakdowns = [
                        h.get("contribution_breakdown")
                        for h in hyps
                        if h.get("contribution_breakdown")
                    ]
                for bd in breakdowns:
                    if not bd:
                        continue
                    with st.expander(
                        f"#{bd.get('kind')} conf={bd.get('confidence')} — {bd.get('title')}",
                        expanded=(bd.get("hypothesis_id") == lead.get("hypothesis_id")),
                    ):
                        if bd.get("top_driver_statement"):
                            st.info(
                                f"Top driver: {bd.get('top_driver_statement')} "
                                f"(delta if removed = {bd.get('top_driver_delta')})"
                            )
                        bars = _contrib_bars_html(bd.get("contributions") or [])
                        if bars:
                            st.markdown(bars, unsafe_allow_html=True)
                        rows = []
                        for c in bd.get("contributions") or []:
                            sign = "+" if c.get("polarity") == "support" else "-"
                            rows.append(
                                {
                                    "contrib": f"{sign}{float(c.get('weight') or 0):.2f}",
                                    "polarity": c.get("polarity"),
                                    "statement": c.get("statement"),
                                    "delta_if_removed": c.get("delta_if_removed"),
                                    "events": c.get("event_indices"),
                                    "mitre": ", ".join(c.get("mitre_ids") or []),
                                }
                            )
                        if rows:
                            st.dataframe(rows, use_container_width=True, hide_index=True)

                if pivots:
                    st.markdown("### Evidenze pivot (auto-probe)")
                    st.dataframe(pivots, use_container_width=True, hide_index=True)

                for h in hyps:
                    with st.expander(f"#{h.get('rank')} conf={h.get('confidence')} — {h.get('title')}"):
                        st.caption(h.get("kind"))
                        st.write(h.get("narrative") or "")
                        st.markdown("**Support**")
                        for c in [c for c in (h.get("claims") or []) if c.get("polarity") == "support"]:
                            st.write(f"- (+{c.get('weight')}) {c.get('statement')}")
                        st.markdown("**Contradict**")
                        contr = [c for c in (h.get("claims") or []) if c.get("polarity") == "contradict"]
                        if not contr:
                            st.write("- (nessuna)")
                        for c in contr:
                            st.write(f"- (-{c.get('weight')}) {c.get('statement')}")
                        cff = h.get("counterfactual") or {}
                        if cff:
                            st.markdown("**Counterfactual automatico**")
                            st.json(cff)

            with sub_whatif:
                st.markdown("### Cosa guida davvero la conclusione?")
                st.caption(
                    "Togli una o piu evidenze (claim). Athena ricalcola TUTTE le ipotesi con lo stesso scorer."
                )
                # Build claim catalog from leading + top3
                claim_options = []
                claim_map = {}
                for h in hyps[:4]:
                    for c in h.get("claims") or []:
                        if c.get("polarity") != "support":
                            continue
                        cid = c.get("claim_id")
                        if not cid or cid in claim_map:
                            continue
                        label = f"[{h.get('rank')}] (+{c.get('weight')}) {c.get('statement')}"
                        claim_options.append(label)
                        claim_map[label] = cid

                selected = st.multiselect(
                    "Evidenze da rimuovere (what-if)",
                    options=claim_options,
                    default=[],
                    key="dx_whatif_claims",
                )
                drop_ids = [claim_map[s] for s in selected if s in claim_map]

                # Optional event drops
                all_events = sorted(
                    {
                        int(i)
                        for h in hyps
                        for c in (h.get("claims") or [])
                        for i in (c.get("event_indices") or [])
                        if str(i).lstrip("-").isdigit()
                    }
                )
                drop_events = st.multiselect(
                    "Eventi grezzi da rimuovere (opzionale)",
                    options=all_events,
                    default=[],
                    key="dx_whatif_events",
                )

                run_wi = st.button("Ricalcola what-if", type="primary", key="dx_run_whatif")
                if run_wi or drop_ids or drop_events:
                    report = what_if_from_diagnosis_dict(
                        dx,
                        drop_claim_ids=drop_ids,
                        drop_event_indices=list(drop_events),
                    )
                    st.session_state["last_whatif"] = report

                report = st.session_state.get("last_whatif")
                if report:
                    m1, m2, m3 = st.columns(3)
                    m1.metric(
                        "Conf guida before",
                        f"{float(report.get('before_leading_confidence') or 0):.2f}",
                    )
                    m2.metric(
                        "Conf guida after",
                        f"{float(report.get('after_leading_confidence') or 0):.2f}",
                        delta=f"{(float(report.get('after_leading_confidence') or 0) - float(report.get('before_leading_confidence') or 0)):+.2f}",
                    )
                    flip = bool(report.get("leader_flipped"))
                    m3.metric("Leader flip", "YES" if flip else "no")
                    if flip:
                        st.error(report.get("interpretation") or "")
                    else:
                        st.success(report.get("interpretation") or "")

                    st.markdown(
                        f"**Before:** {report.get('before_leading_title')}  \n"
                        f"**After:** {report.get('after_leading_title')}"
                    )
                    col_b, col_a = st.columns(2)
                    with col_b:
                        st.markdown("#### Before")
                        st.dataframe(report.get("before") or [], use_container_width=True, hide_index=True)
                    with col_a:
                        st.markdown("#### After")
                        st.dataframe(report.get("after") or [], use_container_width=True, hide_index=True)
                    st.caption(report.get("method") or "")
                else:
                    st.info("Seleziona evidenze e premi Ricalcola what-if.")

            with sub_graph:
                st.markdown("### Differential Diagnosis Graph")
                st.caption("Ipotesi <- claim support/contradict <- eventi · missing gaps.")
                ascii_g = dx.get("diagnosis_graph_ascii") or ""
                if ascii_g:
                    st.code(ascii_g, language="text")
                mer = dx.get("diagnosis_graph_mermaid") or ""
                if mer:
                    with st.expander("Mermaid source (copiabile in paper/figure)"):
                        st.code(mer, language="mermaid")
                        try:
                            st.markdown(f"```mermaid\n{mer}\n```")
                        except Exception:
                            pass
                g = dx.get("diagnosis_graph") or {}
                if g.get("nodes"):
                    st.markdown("#### Nodi")
                    st.dataframe(
                        [
                            {
                                "id": n.get("id"),
                                "kind": n.get("kind"),
                                "label": n.get("label"),
                                "conf": n.get("confidence"),
                                "polarity": n.get("polarity"),
                                "weight": n.get("weight"),
                            }
                            for n in g.get("nodes") or []
                        ],
                        use_container_width=True,
                        hide_index=True,
                        height=280,
                    )
                    st.markdown("#### Archi")
                    st.dataframe(
                        [
                            e
                            for e in (g.get("edges") or [])
                            if e.get("rel") != "grounded_in"
                        ],
                        use_container_width=True,
                        hide_index=True,
                        height=220,
                    )

            with sub_story:
                st.markdown("### Attack Storyboard")
                board = dx.get("storyboard") or []
                if board:
                    for i, s in enumerate(board):
                        st.markdown(_story_card_html(s), unsafe_allow_html=True)
                        if i < len(board) - 1:
                            st.markdown('<div class="story-arrow">↓</div>', unsafe_allow_html=True)
                        with st.expander(f"Dettaglio step {s.get('order')}"):
                            st.write(s.get("description") or "")
                            st.json(
                                {
                                    "mitre": s.get("mitre_ids"),
                                    "events": s.get("event_indices"),
                                    "evidence_refs": s.get("evidence_refs"),
                                    "snippets": s.get("raw_snippets"),
                                }
                            )
                else:
                    st.caption("Storyboard vuoto")

                st.markdown("### Narrativa forense (evidence-anchored)")
                for seg in dx.get("narrative_segments") or []:
                    anchor = "[*]" if seg.get("anchored") else "[ ]"
                    ts = seg.get("timestamp") or ""
                    st.markdown(
                        f'<div class="narr-seg">{anchor} <b>{seg.get("phase")}</b> {ts}<br/>{seg.get("text")}</div>',
                        unsafe_allow_html=True,
                    )
                    if seg.get("event_indices"):
                        st.caption(
                            "events " + ", ".join(f"#{i}" for i in seg.get("event_indices")[:8])
                            + (" · MITRE " + ", ".join(seg.get("mitre_ids") or []) if seg.get("mitre_ids") else "")
                        )

            with sub_hunt:
                st.markdown("### Threat Hunting Assistant")
                st.caption("Se fossi un analista esperto, cosa controllerei dopo?")
                for hs in dx.get("hunt_suggestions") or []:
                    pri = str(hs.get("priority") or "medium").upper()
                    st.markdown(f"**[{pri}] {hs.get('title')}**")
                    if hs.get("why"):
                        st.write(hs.get("why"))
                    for ck in hs.get("checks") or []:
                        st.write(f"- {ck}")
                    if hs.get("based_on_phases"):
                        st.caption("fasi: " + ", ".join(hs.get("based_on_phases") or []))

                st.markdown("### Next likely steps (adversary simulation)")
                st.caption("Prior analitici — non detection. Basati su fasi osservate vs ATT&CK progression.")
                nls = dx.get("next_likely_steps") or []
                if nls:
                    st.dataframe(nls, use_container_width=True, hide_index=True)
                else:
                    st.caption("Nessun next-step suggerito")

                st.markdown("### Priorita investigator")
                for p in dx.get("investigator_priorities") or []:
                    st.write(f"- {p}")
                st.markdown("### Missing evidence (globali)")
                for m in dx.get("missing_evidence") or []:
                    st.write(
                        f"- [{m.get('priority')}] {m.get('description')} -> {m.get('suggested_action')}"
                    )


            with sub_mem:
                st.markdown("### Local CTI Memory")
                st.caption(
                    "Memoria investigativa locale sul Knowledge Graph. "
                    "Confronta hash, domini, TTP, sequenze e pattern con i case gia visti."
                )
                cm = dx.get("case_memory") or {}
                fp = dx.get("case_fingerprint") or {}
                stored = dx.get("stored_case") or {}
                sims = dx.get("similar_cases") or []

                m1, m2, m3, m4 = st.columns(4)
                m1.metric("Memory size", cm.get("memory_size") or len(sims))
                m2.metric("Similar hits", len(sims))
                m3.metric("FP hash", str(fp.get("fingerprint_hash") or "n/d")[:10])
                m4.metric("Stored", "yes" if stored.get("case_id") else "no")

                if stored.get("case_id"):
                    st.success("Case salvato in memoria: `{}` — {}".format(stored.get("case_id"), stored.get("name")))

                if fp:
                    with st.expander("Fingerprint del case corrente", expanded=False):
                        st.json(
                            {
                                "fingerprint_hash": fp.get("fingerprint_hash"),
                                "leading_kind": fp.get("leading_kind"),
                                "mitre_ids": fp.get("mitre_ids"),
                                "ioc_hashes": fp.get("ioc_hashes"),
                                "ioc_network": fp.get("ioc_network"),
                                "sequence_types": fp.get("sequence_types"),
                                "behavior_types": fp.get("behavior_types"),
                                "attack_phases": fp.get("attack_phases"),
                                "detectors": fp.get("detectors"),
                            }
                        )

                st.markdown("### Case Similarity")
                if sims:
                    for s in sims[:5]:
                        st.markdown(_sim_card_html(s), unsafe_allow_html=True)
                    st.dataframe(
                        [
                            {
                                "similarity_%": s.get("similarity_pct"),
                                "case_id": s.get("case_id"),
                                "source": s.get("source_file"),
                                "leading_kind": s.get("leading_kind"),
                                "hash_match": s.get("exact_hash_match"),
                                "reasons": "; ".join((s.get("reasons") or [])[:2]),
                            }
                            for s in sims
                        ],
                        use_container_width=True,
                        hide_index=True,
                    )
                    for s in sims:
                        pct = s.get("similarity_pct")
                        title = s.get("name") or s.get("source_file") or s.get("case_id")
                        with st.expander(f"{pct}% — {title}"):
                            st.write("; ".join(s.get("reasons") or []) or "pattern match")
                            st.json(
                                {
                                    "case_id": s.get("case_id"),
                                    "components": s.get("components"),
                                    "shared": s.get("shared"),
                                    "leading_title": s.get("leading_title"),
                                    "mitre_ids": s.get("mitre_ids"),
                                    "ioc_hashes": s.get("ioc_hashes"),
                                }
                            )
                else:
                    st.info(
                        "Nessun case simile in memoria (ancora). "
                        "Rilancia l analisi su altri fixture o case reali: la memoria cresce in locale."
                    )
                    if cm.get("method"):
                        st.caption(cm.get("method"))

                # Live memory browser
                st.markdown("### Memoria completa (KG)")
                try:
                    from athena.knowledge.case_memory import CaseMemory
                    all_cases = CaseMemory(orch.kg).list_cases(limit=30)
                    if all_cases:
                        st.dataframe(all_cases, use_container_width=True, hide_index=True, height=240)
                    else:
                        st.caption("Memoria vuota")
                except Exception as _e:
                    st.caption(f"Memory browser n/d: {_e}")



with tab_wb:
    st.markdown("#### Case Workbench")
    st.caption("Ciclo investigativo: stato, note, what-if history, feedback TP/FP, diff, package ZIP.")
    from athena.cases.workbench import CaseWorkbench, CaseStatus
    from athena.cases.diff import diff_cases, diff_whatif_reports
    from athena.hypotheses.weights import WeightStore
    from pathlib import Path as _P

    wb = CaseWorkbench()
    analyst = st.text_input("Analyst", value="analyst", key="wb_analyst")
    c_new, c_list = st.tabs(["Salva / gestisci case corrente", "Case salvati + diff"])

    with c_new:
        res = st.session_state.get("last_result")
        if not res:
            st.info("Esegui prima un'analisi in CASE / LOG")
        else:
            st.write("Source: `{}`".format(res.get("source_file") or res.get("file")))
            title = st.text_input("Titolo case", value="Case {}".format(res.get("source_file") or "analisi"), key="wb_title")
            if st.button("Crea case da ultima analisi", type="primary", key="wb_create"):
                case = wb.create_from_analysis(res, title=title, analyst=analyst)
                st.session_state["wb_active_case_id"] = case.get("case_id")
                st.success("Case creato: {}".format(case.get("case_id")))

            active_id = st.text_input("Case ID attivo", value=st.session_state.get("wb_active_case_id") or "", key="wb_active_in")
            case = wb.get(active_id) if active_id else None
            if case:
                st.session_state["wb_active_case_id"] = case.get("case_id")
                st.markdown("**Attivo:** `{}` — **{}** — {}".format(case.get("case_id"), case.get("status"), case.get("title")))
                statuses = [s.value for s in CaseStatus]
                cur = case.get("status") if case.get("status") in statuses else statuses[0]
                new_status = st.selectbox("Stato", options=statuses, index=statuses.index(cur), key="wb_status")
                reason = st.text_input("Motivo cambio stato", key="wb_status_reason")
                if st.button("Aggiorna stato", key="wb_set_status"):
                    case = wb.set_status(case["case_id"], new_status, analyst=analyst, reason=reason)
                    st.success("status={}".format(case.get("status")))
                note = st.text_area("Nuova nota", key="wb_note")
                if st.button("Aggiungi nota", key="wb_add_note") and (note or "").strip():
                    case = wb.add_note(case["case_id"], note, analyst=analyst)
                    st.success("nota ok")
                sev = st.selectbox("Severity override", ["", "BASSO", "MEDIO", "ALTO", "CRITICO"], key="wb_sev")
                sev_reason = st.text_input("Motivo override (obbligatorio)", key="wb_sev_reason")
                if st.button("Applica override", key="wb_sev_btn") and sev:
                    try:
                        case = wb.set_severity_override(case["case_id"], sev, sev_reason, analyst=analyst)
                        st.success("override ok")
                    except Exception as e:
                        st.error(str(e))
                last_wi = st.session_state.get("last_whatif")
                if last_wi and st.button("Salva ultimo what-if nel case", key="wb_save_wi"):
                    case = wb.add_whatif(case["case_id"], last_wi, analyst=analyst)
                    st.success("what-if salvato")
                st.markdown("### Feedback TP/FP (pesi locali)")
                hyps = (case.get("diagnosis") or {}).get("hypotheses") or (res.get("diagnosis") or {}).get("hypotheses") or []
                claim_opts, claim_map = [], {}
                for h in hyps[:5]:
                    for c in h.get("claims") or []:
                        lab = "[{}] ({}) {}".format(h.get("kind"), c.get("polarity"), c.get("statement"))
                        claim_opts.append(lab)
                        claim_map[lab] = (c, h.get("kind"))
                pick = st.selectbox("Claim", options=claim_opts or ["(nessun claim)"], key="wb_claim_pick")
                fb_label = st.radio("Etichetta", options=["tp", "fp"], horizontal=True, key="wb_fb_label")
                fb_note = st.text_input("Nota feedback", key="wb_fb_note")
                if st.button("Registra feedback + aggiorna pesi", key="wb_fb_btn") and pick in claim_map:
                    c, kind = claim_map[pick]
                    case = wb.add_feedback(case["case_id"], label=fb_label, claim=c, hypothesis_kind=kind, analyst=analyst, note=fb_note, apply_weights=True)
                    st.success("feedback ok")
                st.markdown("### What-if history")
                wh = case.get("whatif_history") or []
                if wh:
                    st.dataframe([{"ts": w.get("ts"), "flip": w.get("leader_flipped"), "before": w.get("before_leading_title"), "after": w.get("after_leading_title"), "conf_after": w.get("after_leading_confidence")} for w in wh], use_container_width=True, hide_index=True)
                    if len(wh) >= 2:
                        i1 = st.number_input("What-if A", 0, len(wh)-1, 0, key="wi_a")
                        i2 = st.number_input("What-if B", 0, len(wh)-1, len(wh)-1, key="wi_b")
                        if st.button("Diff what-if A vs B", key="wi_diff"):
                            st.json(diff_whatif_reports(wh[int(i1)], wh[int(i2)]))
                else:
                    st.caption("Nessun what-if salvato. Esegui what-if in DIAGNOSI e salvalo qui.")
                st.markdown("### Notes")
                for n in case.get("notes") or []:
                    st.write("- [{}] **{}**: {}".format(n.get("ts"), n.get("author"), n.get("text")))
                with st.expander("Activity log"):
                    st.json((case.get("activity") or [])[-20:])
                out_name = st.text_input("Package zip", value="{}_package.zip".format(case.get("case_id")), key="wb_zip")
                if st.button("Esporta case package ZIP", key="wb_pack"):
                    path = wb.export_package(case["case_id"], out_name)
                    st.download_button("Download package", data=_P(path).read_bytes(), file_name=_P(path).name, mime="application/zip", key="wb_dl")

    with c_list:
        rows = wb.list_cases(limit=40)
        st.dataframe(rows, use_container_width=True, hide_index=True)
        ids = [r.get("case_id") for r in rows if r.get("case_id")]
        if len(ids) >= 2:
            ca = st.selectbox("Case A", ids, key="diff_a")
            cb = st.selectbox("Case B", ids, index=min(1, len(ids)-1), key="diff_b")
            if st.button("Diff case A vs B", key="diff_btn"):
                a, b = wb.get(ca), wb.get(cb)
                if a and b:
                    st.json(diff_cases(a, b))
        st.markdown("### Local weight store")
        st.json(WeightStore().summary())

with tab_mitre:
    st.markdown("#### Ricerca technique o investigazione IOC")
    q = st.text_input("ID MITRE, nome technique, oppure IOC", placeholder="T1059.001 | powershell | 8.8.8.8")
    if q:
        clean = "".join(c for c in q if c.isalnum() or c in " .-_.:/@")
        clean = clean.strip()[:120]
        if clean.upper().startswith("T") and " " not in clean:
            tech = orch.kg.get_technique(clean)
            if tech:
                st.success(f"{tech.get('id')} — {tech.get('name')}")
                st.write(tech.get("description") or "")
                insight = orch.kg.insights_for_techniques([clean.upper()])
                st.markdown("**Graph neighbors / paths**")
                st.json(
                    {
                        "paths": insight.get("paths", [])[:15],
                        "detection_rules": insight.get("detection_rules", [])[:15],
                        "related_actors": insight.get("related_actors", [])[:10],
                    }
                )
            else:
                st.warning("Technique non trovata nel KG")
        elif clean.upper().startswith("T") is False and not any(x in clean for x in ".:@/"):
            results = orch.kg.search_by_name(clean)
            if results:
                for r in results[:15]:
                    st.write(f"**{r['id']}** — {r['name']}")
            else:
                st.info("Nessun risultato nome technique")
        else:
            req = AnalysisRequest(intent=Intent.INVESTIGATE, raw_input=clean)
            inv = orch.run(req).to_legacy_dict()
            st.json(inv)

with tab_kg:
    st.markdown("#### Knowledge Graph locale (SQLite)")
    st.write(orch.kg.stats())
    st.caption(str(orch.kg.db_path))
    probe = st.text_input("Espandi technique nel grafo", value="T1059.001")
    if st.button("Query graph"):
        insight = orch.kg.insights_for_techniques([probe.upper()])
        st.json(insight)

with tab_info:
    st.markdown(
        """
### Metodo Athena (SAD + DDX v2)

1. **Parse & normalize** telemetria Sysmon
2. **Correlation deterministica** (regole YAML versionate + process tree)
3. **Knowledge Graph** (technique, IOC, detection rules, path)
4. **Explainability** — ogni finding ha `evidence_refs` tracciabili
5. **Evidence-based Differential Diagnosis (v2)** — pezzo innovativo:
   - ipotesi concorrenti con claim support/contradict pesati
   - **Confidence contribution** (+/- leave-one-out)
   - **What-if counterfactual interattivo** (drop claim -> ricalcolo confidenze / leader flip)
   - **DDX Graph** (ipotesi <- claim <- eventi + missing gaps)
   - **Attack Storyboard** + narrativa forense evidence-anchored
   - **Threat Hunting Assistant** + next-likely ATT&CK steps
6. **LLM locale (opzionale)** — narrativa JSON validata; non crea/ranka ipotesi; non altera risk/MITRE

Posizionamento: Athena non dice solo "ecco la risposta". Mostra tutte le spiegazioni plausibili e perche una e piu forte. LLM come giudice/narratore, non oracolo.

Export: case JSON, Markdown DFIR (sezione DDX), STIX 2.1.
"""
    )
