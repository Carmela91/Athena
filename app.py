import streamlit as st
import streamlit.components.v1 as components
import tempfile
import os
from athena.orchestrator.orchestrator import Orchestrator

st.set_page_config(page_title="ATHENA", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
    .stApp { background-color: #050508; }
    .athena-title {
        font-size: 6.5rem;
        font-weight: 900;
        letter-spacing: 12px;
        text-align: center;
        background: linear-gradient(90deg, #00f5ff, #bf00ff, #00f5ff);
        background-size: 200% auto;
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        animation: fadeInScale 2s ease-out, shine 4s linear infinite;
        margin-bottom: 0;
        text-shadow: 0 0 30px rgba(0, 245, 255, 0.6);
    }
    .subtitle {
        text-align: center;
        color: #00f5ff;
        font-size: 1.5rem;
        letter-spacing: 4px;
        margin-top: -20px;
        text-shadow: 0 0 15px #00f5ff;
        animation: fadeIn 2.5s ease-out;
    }
    @keyframes fadeInScale {
        0% { opacity: 0; transform: scale(0.4) translateY(40px); }
        100% { opacity: 1; transform: scale(1) translateY(0); }
    }
    @keyframes shine {
        0% { background-position: 0% center; }
        100% { background-position: 200% center; }
    }
    @keyframes fadeIn {
        0% { opacity: 0; }
        100% { opacity: 1; }
    }
    .cyber-card {
        background: rgba(0, 20, 30, 0.75);
        border: 1px solid #00f5ff;
        border-radius: 12px;
        padding: 1.5rem;
        margin: 1rem 0;
        backdrop-filter: blur(4px);
    }
    .status-box {
        background: rgba(0, 245, 255, 0.1);
        border: 1px solid #00f5ff;
        border-radius: 8px;
        padding: 0.6rem 1rem;
        margin: 0.4rem 0;
        color: #00f5ff;
        font-weight: 500;
    }
</style>
""", unsafe_allow_html=True)

st.markdown('<div class="athena-title">ATHENA</div>', unsafe_allow_html=True)
st.markdown('<div class="subtitle">LOCAL CYBER INTELLIGENCE COPILOT</div>', unsafe_allow_html=True)

components.html("""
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
""", height=180, scrolling=False)

st.markdown("<br>", unsafe_allow_html=True)

@st.cache_resource
def get_orchestrator():
    return Orchestrator()

orchestrator = get_orchestrator()

tab1, tab2, tab3 = st.tabs(["📡 ANALISI LOG", "🔍 RICERCA MITRE", "ℹ️ INFO"])

with tab1:
    st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
    uploaded_file = st.file_uploader("Carica file JSON o XML Sysmon", type=["json", "xml"])
    st.markdown('</div>', unsafe_allow_html=True)

    if uploaded_file is not None:
        # Limite dimensione file (10 MB)
        if uploaded_file.size > 10 * 1024 * 1024:
            st.error("File troppo grande (massimo 10 MB)")
            st.stop()

        if st.button("▶️ AVVIA ANALISI", type="primary", use_container_width=True):
            suffix = ".xml" if uploaded_file.name.lower().endswith(".xml") else ".json"
            with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
                tmp.write(uploaded_file.getvalue())
                tmp_path = tmp.name

            with st.spinner("Analisi in corso..."):
                result = orchestrator.handle("analyze", file=tmp_path)
            os.unlink(tmp_path)

            suggestions = result.get("mitre_suggestions", [])
            risk = "BASSO" if not suggestions else "MEDIO" if len(suggestions) < 3 else "ALTO"

            c1, c2, c3 = st.columns(3)
            c1.metric("Eventi", result.get("events_parsed", 0))
            c2.metric("Technique", len(suggestions))
            c3.metric("Rischio", risk)

            st.subheader("Technique MITRE")
            for tech in suggestions:
                with st.expander(f"{tech['id']} — {tech['name']}"):
                    st.write(tech.get("description", "")[:500])
            multi = result.get("multi_event", {})
            if multi.get("parent_child") or multi.get("sequences") or multi.get("behaviors"):
                st.subheader("Analisi Multi-Evento e Minacce Avanzate")

                # Sequenze
                if multi.get("sequences"):
                    st.warning("Sequenze sospette rilevate")
                    for seq in multi["sequences"]:
                        sev = seq.get("severity", "")
                        icon = "🔴" if sev == "HIGH" else "🟡"
                        st.write(f"{icon} *{seq['type']}* — {seq.get('description', '')}")

                # Comportamenti avanzati
                if multi.get("behaviors"):
                    st.subheader("Comportamenti rilevati")
                    for b in multi["behaviors"]:
                        sev = b.get("severity", "")
                        icon = "🔴" if sev == "HIGH" else "🟡" if sev == "MEDIUM" else "🟢"
                        st.write(f"{icon} *{b['type']}* — {b.get('details', '')}")

                # Parent-Child
                if multi.get("parent_child"):
                    with st.expander(f"Relazioni Parent-Child ({len(multi['parent_child'])})"):
                        st.json(multi["parent_child"])       
  
            st.subheader("Explainability")
            expl = result.get("explainability", {})
            st.markdown(f"*Rischio calcolato:* {expl.get('risk_level', 'N/A')}")
            st.markdown("*Spiegazione strutturata:*")
            st.markdown(expl.get("raw", "Non disponibile"))
            st.markdown("---")
            if st.button("📄 Genera e Scarica Report"):
                from athena.report.generator import ReportGenerator
                gen = ReportGenerator()
                md = gen.generate_markdown(result)
                st.download_button(
                    label="Scarica Report Markdown",
                    data=md,
                    file_name="athena_report.md",
                    mime="text/markdown"
      )

with tab2:
    st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
    query = st.text_input("Cerca technique (ID o nome)", placeholder="es. T1059 o powershell")
    if query:
        # Sanitizzazione input
        clean_query = "".join(c for c in query if c.isalnum() or c in " .-_")
        clean_query = clean_query.strip()[:60]
        if not clean_query:
            st.warning("Input non valido")
        else:
            if clean_query.upper().startswith("T"):
                tech = orchestrator.kg.get_technique(clean_query)
                if tech:
                    st.success(f"*{tech['id']}* — {tech['name']}")
                    st.write(tech.get("description", ""))
                else:
                    st.warning("Technique non trovata")
            else:
                results = orchestrator.kg.search_by_name(clean_query)
                if results:
                    for r in results[:8]:
                        st.write(f"*{r['id']}* — {r['name']}")
                else:
                    st.info("Nessun risultato")
    st.markdown('</div>', unsafe_allow_html=True)

with tab3:
    st.markdown("""
    *Athena* è un copilota locale per SOC e Threat Intelligence.
    
    - 100% locale
    - Knowledge Graph MITRE ATT&CK
    - Correlazione automatica
    - Spiegazione con LLM locale (Ollama)
    - Controlli di sicurezza su input e file
    """)

with st.sidebar:
    st.markdown('<div class="status-box">● SISTEMA ONLINE</div>', unsafe_allow_html=True)
    st.markdown('<div class="status-box">● MITRE CARICATO</div>', unsafe_allow_html=True)
    st.markdown('<div class="status-box">● OLLAMA PRONTO</div>', unsafe_allow_html=True)