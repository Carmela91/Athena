import json
import os
import tempfile
from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components

from athena.models.contracts import AnalysisRequest, Intent
from athena.orchestrator.orchestrator import Orchestrator
from athena.report.generator import ReportGenerator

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
</style>
""",
    unsafe_allow_html=True,
)

st.markdown('<div class="athena-title">ATHENA</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="subtitle">LOCAL DFIR · SOC · THREAT INTEL COPILOT</div>',
    unsafe_allow_html=True,
)

components.html(
    """
<!DOCTYPE html>
<html>
<head>
<style>
    body { margin: 0; overflow: hidden; background: transparent; }
    #matrix { position: fixed; top: 0; left: 0; width: 100vw; height: 100vh; }
</style>
</head>
<body>
<canvas id="matrix"></canvas>
<script>
const canvas = document.getElementById('matrix');
const ctx = canvas.getContext('2d');
function resize() {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
}
resize();
window.onresize = resize;
const chars = '01';
const fontSize = 14;
let columns = Math.floor(canvas.width / fontSize);
let drops = Array(columns).fill(1);
function draw() {
    ctx.fillStyle = 'rgba(5, 5, 8, 0.1)';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#00f5ff';
    ctx.font = fontSize + 'px monospace';
    for (let i = 0; i < drops.length; i++) {
        const text = chars[Math.floor(Math.random() * chars.length)];
        ctx.fillText(text, i * fontSize, drops[i] * fontSize);
        if (drops[i] * fontSize > canvas.height && Math.random() > 0.975) drops[i] = 0;
        drops[i]++;
    }
}
setInterval(draw, 40);
</script>
</body>
</html>
""",
    height=180,
    scrolling=False,
)

st.markdown("<br>", unsafe_allow_html=True)


@st.cache_resource
def get_orchestrator():
    return Orchestrator()


orch = get_orchestrator()
kg_stats = orch.kg.stats()

with st.sidebar:
    st.markdown("### Stato sistema")
    st.markdown(
        f'<div class="status-box">● KG nodes: {kg_stats.get("node_count", 0)} · edges: {kg_stats.get("edge_count", 0)}</div>',
        unsafe_allow_html=True,
    )
    tech_n = len(getattr(orch.kg, "techniques", {}) or {})
    st.markdown(
        f'<div class="status-box">● MITRE techniques loaded: {tech_n}</div>',
        unsafe_allow_html=True,
    )
    rules_n = len(getattr(orch.correlator, "rules", []) or [])
    st.markdown(
        f'<div class="status-box">● Detection rules: {rules_n}</div>',
        unsafe_allow_html=True,
    )
    try:
        from athena.engines.soc.detectors.yara_scan import YaraDetector
        _yi = YaraDetector().info()
        st.markdown(
            f'<div class="status-box">● YARA: {_yi.get("status")} · rules={len(_yi.get("rule_files") or [])}</div>',
            unsafe_allow_html=True,
        )
    except Exception:
        st.markdown('<div class="status-box">● YARA: n/d</div>', unsafe_allow_html=True)
    try:
        _hn = sum(
            1
            for n in orch.kg.iter_iocs()
            if (n.get("properties") or {}).get("type") in {"md5", "sha1", "sha256"}
        )
    except Exception:
        _hn = 0
    st.markdown(
        f'<div class="status-box">● Hash IOC in KG: {_hn}</div>',
        unsafe_allow_html=True,
    )
    enable_llm = st.toggle("LLM narrative (Ollama)", value=True)
    st.caption("Il risk score resta deterministico anche con LLM attivo.")
    st.markdown("---")
    st.markdown("**Modalità indagine**")
    st.caption("Timeline · Process tree · Evidence refs · IOC · Graph paths")

tab_case, tab_dx, tab_mitre, tab_kg, tab_info = st.tabs(
    ["📁 CASE / LOG", "🧠 DIAGNOSI", "🔍 MITRE / IOC", "🕸️ KNOWLEDGE GRAPH", "ℹ️ METODO"]
)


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
            st.caption(
                "Detector specializzati + YARA locale opzionale + hash match su KG IOC (no cloud)"
            )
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
                st.warning(
                    f"{s.get('type')} [{s.get('severity')}] — eventi {s.get('event_indices')}"
                )
                st.caption(s.get("description") or "")

        if multi.get("behaviors"):
            st.markdown("### Comportamenti")
            for b in multi["behaviors"]:
                st.write(
                    f"**{b.get('type')}** ({b.get('severity')}) — {b.get('details')}"
                )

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
                    options={"enable_llm": enable_llm},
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
                        options={"enable_llm": enable_llm},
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
    st.markdown("#### Investigazione differenziale")
    st.caption(
        "Ipotesi concorrenti con evidence a favore/contro e counterfactual. "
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
            c1, c2, c3 = st.columns(3)
            c1.metric("Ipotesi", len(hyps))
            lead = next((h for h in hyps if h.get("hypothesis_id") == dx.get("leading_hypothesis_id")), hyps[0])
            c2.metric("Ipotesi guida conf", f"{float(lead.get('confidence') or 0):.2f}")
            cf = lead.get("counterfactual") or {}
            c3.metric("Catena resiliente", str(cf.get("chain_resilient")))
            st.markdown(f"**Guida:** {lead.get('title')}")
            st.write(lead.get("narrative") or "")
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
            for h in hyps:
                with st.expander(f"#{h.get('rank')} conf={h.get('confidence')} — {h.get('title')}"):
                    st.caption(h.get("kind"))
                    st.write(h.get("narrative") or "")
                    st.markdown("**Support**")
                    for c in [c for c in (h.get("claims") or []) if c.get("polarity") == "support"]:
                        st.write(f"- (+{c.get('weight')}) {c.get('statement')}")
                        if c.get("evidence_refs"):
                            st.caption("evidence: " + ", ".join(c.get("evidence_refs")[:6]))
                    st.markdown("**Contradict**")
                    contr = [c for c in (h.get("claims") or []) if c.get("polarity") == "contradict"]
                    if not contr:
                        st.write("- (nessuna)")
                    for c in contr:
                        st.write(f"- (-{c.get('weight')}) {c.get('statement')}")
                    cff = h.get("counterfactual") or {}
                    st.markdown("**Counterfactual**")
                    st.json(cff)
                    st.markdown("**Missing evidence**")
                    for m in h.get("missing_evidence") or []:
                        st.write(f"- [{m.get('priority')}] {m.get('description')} → {m.get('suggested_action')}")
            st.markdown("### Priorità investigator")
            for p in dx.get("investigator_priorities") or []:
                st.write(f"- {p}")
            st.markdown("### Missing evidence (globali)")
            for m in dx.get("missing_evidence") or []:
                st.write(f"- [{m.get('priority')}] {m.get('description')} → {m.get('suggested_action')}")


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
### Metodo Athena (allineato al SAD v1.1)

1. **Parse & normalize** telemetria Sysmon
2. **Correlation deterministica** (regole YAML versionate + process tree)
3. **Knowledge Graph** (technique, IOC, detection rules, path)
4. **Explainability** — ogni finding ha `evidence_refs` tracciabili
5. **LLM locale (opzionale)** — solo narrativa JSON validata; **non** altera risk/MITRE

Pensato per **indagini DFIR**: timeline, process tree, IOC, attack chain, export case JSON/Markdown.

**Innovazione minacce recenti**: regole per encoded PS, LSASS access, defender tamper,
MSBuild proxy, cloud exfil (rclone), browser cookie theft, ransomware precursors.
"""
    )
