import json
import re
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
    .stApp {
        background-color: #070a0f; color: #e8f7ff;
        --primary-color: #00E5FF;
        --ath-cyan: #00E5FF;
        --ath-violet: #7C5CFF;
        --ath-success: #00FFB3;
        --ath-warn: #FFC857;
        --ath-crit: #FF5C7A;
    }
    .athena-title {
        font-size: 3.2rem; font-weight: 800; letter-spacing: 6px; text-align: center;
        background: linear-gradient(90deg, #00E5FF, #7C5CFF, #00E5FF);
        -webkit-background-clip: text; -webkit-text-fill-color: transparent;
        margin-bottom: 0.2rem;
    }
    .subtitle { text-align:center; color:#7ad7ff; letter-spacing:2px; margin-bottom:1rem; }
    .status-box {
        background: rgba(0,229,255,0.08); border:1px solid rgba(0,229,255,0.35); border-radius:8px;
        padding:0.55rem 0.8rem; margin:0.35rem 0; color:#b8f4ff; font-size:0.92rem;
    }
    .finding-card {
        border-left: 3px solid #00E5FF; background: rgba(0,30,40,0.55);
        padding: 0.75rem 1rem; margin: 0.4rem 0; border-radius: 6px;
    }
/* === Mission Control Console v1.3.1 === */
    section[data-testid="stSidebar"],
    section[data-testid="stSidebar"] > div,
    section[data-testid="stSidebar"] > div > div {
        border-right: none !important;
        outline: none !important;
    }
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #070b10 0%, #0a1018 55%, #06090e 100%);
        box-shadow: none !important;
    }
    section[data-testid="stSidebar"] > div {
        box-shadow: inset -16px 0 28px -24px rgba(0, 229, 255, 0.08);
    }
    div[data-testid="stSidebarCollapsedControl"],
    section[data-testid="stSidebar"] [data-testid="stSidebarNavSeparator"] {
        border: none !important; box-shadow: none !important;
    }
    /* compact spacing ~15-20% tighter */
    section[data-testid="stSidebar"] .block-container {
        padding: 0.38rem 0.62rem 0.5rem 0.62rem !important;
    }
    section[data-testid="stSidebar"] [data-testid="stElementContainer"] {
        margin-bottom: 0.04rem !important;
    }
    section[data-testid="stSidebar"] [data-testid="stVerticalBlock"] {
        gap: 0.18rem !important;
    }
    section[data-testid="stSidebar"] .stMarkdown p { margin-bottom: 0.08rem !important; }
    section[data-testid="stSidebar"] .cp-header p { margin: 0 !important; line-height: inherit !important; }
    section[data-testid="stSidebar"] label,
    section[data-testid="stSidebar"] [data-testid="stWidgetLabel"] p {
        font-size: 0.76rem !important; color: #b8d4e0 !important; font-weight: 500 !important;
    }
    section[data-testid="stSidebar"] div[data-baseweb="select"] > div {
        background-color: rgba(0, 229, 255, 0.05) !important;
        border-color: rgba(0, 229, 255, 0.22) !important;
        min-height: 1.75rem !important; font-size: 0.78rem !important;
    }
    section[data-testid="stSidebar"] .stButton > button {
        border-radius: 5px !important; min-height: 1.7rem !important;
        padding-top: 0.15rem !important; padding-bottom: 0.15rem !important;
        font-size: 0.74rem !important; letter-spacing: 0.05em; font-weight: 600 !important;
        border: 1px solid rgba(0, 229, 255, 0.32) !important;
        background: rgba(0, 229, 255, 0.07) !important; color: #e8f7ff !important;
    }
    section[data-testid="stSidebar"] .stButton > button:hover {
        border-color: #00E5FF !important;
        background: rgba(0, 229, 255, 0.15) !important; color: #00E5FF !important;
    }

    /* --- TOGGLES: cyan ON (#00E5FF) / dark-gray OFF (#39424E) — never alarm red --- */
    section[data-testid="stSidebar"] [data-baseweb="switch"],
    section[data-testid="stSidebar"] label[data-baseweb="switch"] {
        margin: 0 !important;
    }
    /* OFF track */
    section[data-testid="stSidebar"] [data-baseweb="switch"] > div,
    section[data-testid="stSidebar"] label[data-baseweb="switch"] > div:first-child {
        background-color: #39424E !important;
        background-image: none !important;
        height: 16px !important;
        min-width: 30px !important;
        border: 1px solid rgba(255,255,255,0.06) !important;
    }
    /* OFF thumb */
    section[data-testid="stSidebar"] [data-baseweb="switch"] > div > div {
        background-color: #c8d2dc !important;
        width: 12px !important; height: 12px !important;
        box-shadow: none !important;
    }
    /* ON track */
    section[data-testid="stSidebar"] [data-baseweb="switch"][aria-checked="true"] > div,
    section[data-testid="stSidebar"] label[data-baseweb="switch"][aria-checked="true"] > div:first-child,
    section[data-testid="stSidebar"] [data-baseweb="switch"] > div[data-checked="true"],
    section[data-testid="stSidebar"] [data-baseweb="switch"] input:checked + div {
        background-color: #00E5FF !important;
        background-image: none !important;
        border-color: rgba(0, 229, 255, 0.55) !important;
        box-shadow: 0 0 8px rgba(0, 229, 255, 0.35) !important;
    }
    /* ON thumb */
    section[data-testid="stSidebar"] [data-baseweb="switch"][aria-checked="true"] > div > div,
    section[data-testid="stSidebar"] [data-baseweb="switch"] > div[data-checked="true"] > div {
        background-color: #041018 !important;
    }
    /* override any inline red/pink Streamlit theme paint (OFF default then ON wins) */
    section[data-testid="stSidebar"] [data-baseweb="switch"] > div[style*="background"] {
        background-color: #39424E !important;
        background-image: none !important;
    }
    section[data-testid="stSidebar"] [data-baseweb="switch"][aria-checked="true"] > div[style*="background"],
    section[data-testid="stSidebar"] [data-baseweb="switch"] > div[data-checked="true"][style*="background"] {
        background-color: #00E5FF !important;
        background-image: none !important;
        box-shadow: 0 0 8px rgba(0, 229, 255, 0.35) !important;
    }

    /* slider thumb cyan */
    section[data-testid="stSidebar"] div[data-baseweb="slider"] div[role="slider"] {
        background-color: #00E5FF !important;
        border-color: #00E5FF !important;
        box-shadow: 0 0 6px rgba(0, 229, 255, 0.45);
    }
    section[data-testid="stSidebar"] div[data-baseweb="slider"] > div > div {
        background-color: rgba(0, 229, 255, 0.35) !important;
    }

    /* Header block — no overlap, clear vertical rhythm */
    .cp-header {
        display: block;
        margin: 0 0 0.55rem 0;
        padding: 0.15rem 0 0.5rem 0;
        border-bottom: 1px solid rgba(0, 229, 255, 0.12);
    }
    .cp-header .cp-brand,
    .cp-header .cp-title,
    .cp-header .cp-sub,
    .cp-header .cp-domains {
        display: block;
        position: static;
        float: none;
        clear: both;
        white-space: normal;
        overflow: visible;
        text-overflow: unset;
    }
    .cp-brand {
        font-size: 0.62rem; letter-spacing: 0.3em; color: #00E5FF;
        font-weight: 700; text-transform: uppercase;
        margin: 0 0 0.35rem 0; line-height: 1.45; padding: 0;
    }
    .cp-title {
        font-size: 1.05rem; font-weight: 800; letter-spacing: 0.14em;
        color: #e8f7ff; margin: 0 0 0.4rem 0; line-height: 1.35; padding: 0;
    }
    .cp-sub {
        color: #5a7a8c; font-size: 0.62rem; letter-spacing: 0.1em;
        margin: 0 0 0.35rem 0; line-height: 1.45; text-transform: uppercase; padding: 0;
    }
    .cp-domains {
        color: #7a9aab; font-size: 0.58rem; letter-spacing: 0.07em;
        margin: 0; line-height: 1.5; padding: 0; border: none;
    }
    /* help icons discreet */
    section[data-testid="stSidebar"] [data-testid="stTooltipHoverTarget"],
    section[data-testid="stSidebar"] [data-testid="tooltipHoverTarget"],
    section[data-testid="stSidebar"] .stTooltipIcon,
    section[data-testid="stSidebar"] span[data-testid="stIconMaterial"] {
        opacity: 0.35 !important;
        transform: scale(0.82);
    }
    /* compact sliders */
    section[data-testid="stSidebar"] [data-testid="stSlider"] {
        padding-bottom: 0.15rem !important;
    }
    section[data-testid="stSidebar"] [data-testid="stTickBarMin"],
    section[data-testid="stSidebar"] [data-testid="stTickBarMax"] {
        font-size: 0.58rem !important; color: #6a8290 !important;
    }
    /* custom engine switches (button-based, never red) */
    .cp-sw-lab {
        font-size: 0.78rem; color: #c5e2ef; line-height: 1.7;
        padding-top: 0.15rem;
    }
    section[data-testid="stSidebar"] button[kind="primary"] {
        background: #00E5FF !important;
        border: 1px solid #00E5FF !important;
        color: #041018 !important;
        font-weight: 700 !important;
        letter-spacing: 0.06em !important;
        box-shadow: 0 0 8px rgba(0, 229, 255, 0.3) !important;
    }
    section[data-testid="stSidebar"] button[kind="primary"]:hover {
        background: #33ebff !important;
        color: #041018 !important;
        border-color: #33ebff !important;
    }
    section[data-testid="stSidebar"] button[kind="secondary"] {
        background: #39424E !important;
        border: 1px solid rgba(255,255,255,0.08) !important;
        color: #c8d2dc !important;
        font-weight: 600 !important;
        letter-spacing: 0.06em !important;
        box-shadow: none !important;
    }
    section[data-testid="stSidebar"] button[kind="secondary"]:hover {
        border-color: rgba(0, 229, 255, 0.35) !important;
        color: #00E5FF !important;
        background: #2a333c !important;
    }
    .cp-section {
        font-size: 0.56rem; letter-spacing: 0.2em; color: #00E5FF;
        text-transform: uppercase; font-weight: 700;
        margin: 0.38rem 0 0.14rem 0; padding: 0 0 0.1rem 0;
        border-bottom: 1px solid rgba(0, 229, 255, 0.1);
        display: flex; align-items: center; gap: 0.3rem;
    }
    .cp-section::before {
        content: ""; width: 4px; height: 4px; border-radius: 1px;
        background: #00E5FF; box-shadow: 0 0 4px #00E5FF; flex-shrink: 0;
    }
    .cp-hint { color: #5a7a8a; font-size: 0.6rem; margin: 0.02rem 0 0.06rem 0; line-height: 1.2; }
    .cp-engines { display: flex; flex-wrap: wrap; gap: 0.18rem; margin: 0.06rem 0 0.1rem 0; }
    .cp-chip {
        font-size: 0.56rem; letter-spacing: 0.03em; padding: 0.06rem 0.32rem;
        border-radius: 999px; border: 1px solid rgba(0, 229, 255, 0.24);
        background: rgba(0, 229, 255, 0.06); color: #9edfff; white-space: nowrap;
    }
    .cp-chip.on { border-color: rgba(0,255,179,0.4); background: rgba(0,255,179,0.07); color: #00FFB3; }
    .cp-chip.off { border-color: rgba(90,110,120,0.3); background: rgba(20,28,36,0.55); color: #6a7a85; }

    .cp-dot {
        width: 5px; height: 5px; border-radius: 50%; background: #00E5FF;
        box-shadow: 0 0 5px #00E5FF; flex-shrink: 0; display: inline-block;
    }
    .cp-dot.ok { background: #00FFB3; box-shadow: 0 0 5px #00FFB3; }
    .cp-dot.warn { background: #FFC857; box-shadow: 0 0 5px #FFC857; }
    .cp-dot.off { background: #39424E; box-shadow: none; }
    .cp-dot.crit { background: #FF5C7A; box-shadow: 0 0 5px #FF5C7A; }

    /* Situation Report */
    .cp-sitrep {
        background: rgba(0, 229, 255, 0.035);
        border: 1px solid rgba(0, 229, 255, 0.16);
        border-left: 2px solid #00E5FF;
        border-radius: 4px;
        padding: 0.32rem 0.45rem;
        margin: 0.05rem 0 0.15rem 0;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    .cp-sitrep-title {
        font-size: 0.54rem; letter-spacing: 0.2em; text-transform: uppercase;
        color: #00E5FF; font-weight: 700; margin: 0 0 0.22rem 0;
    }
    .cp-sitrep-row {
        display: flex; justify-content: space-between; align-items: baseline;
        gap: 0.4rem; font-size: 0.64rem; line-height: 1.35; padding: 0.02rem 0;
    }
    .cp-sitrep-row .k { color: #7a96a6; }
    .cp-sitrep-row .v { color: #e8f7ff; font-weight: 600; text-align: right; }
    .cp-sitrep-row .v.high, .cp-sitrep-row .v.critico, .cp-sitrep-row .v.critical { color: #FF5C7A; }
    .cp-sitrep-row .v.medio, .cp-sitrep-row .v.medium, .cp-sitrep-row .v.alto { color: #FFC857; }
    .cp-sitrep-row .v.basso, .cp-sitrep-row .v.low { color: #00FFB3; }
    .cp-sitrep-row .v.idle { color: #6a7a85; }
    .cp-sitrep-row .v.investigating { color: #00E5FF; }

    /* Case Status */
    .cp-case {
        background: rgba(124, 92, 255, 0.05);
        border: 1px solid rgba(124, 92, 255, 0.22);
        border-radius: 4px; padding: 0.3rem 0.42rem; color: #d8e8ff;
        font-size: 0.68rem; margin: 0.06rem 0 0.14rem 0; line-height: 1.3;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    .cp-case .case-name { color: #e8f7ff; font-weight: 700; font-size: 0.72rem; margin: 0.05rem 0 0.15rem 0; word-break: break-all; }
    .cp-case .case-empty { color: #6a7a85; font-style: italic; }
    .cp-case .case-meta { color: #9eb6c4; font-size: 0.64rem; }
    .cp-case .case-meta b { color: #c4b5ff; font-weight: 600; }

    /* System Health terminal */
    .cp-health {
        background: rgba(0, 12, 18, 0.55);
        border: 1px solid rgba(0, 229, 255, 0.12);
        border-radius: 4px; padding: 0.28rem 0.4rem 0.24rem 0.4rem;
        margin: 0.04rem 0 0.08rem 0;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    .cp-health-row {
        display: grid; grid-template-columns: 8px minmax(0, 1fr) auto;
        align-items: center; gap: 0.28rem; padding: 0.04rem 0;
        font-size: 0.62rem; line-height: 1.15;
    }
    .cp-health-row .k {
        color: #8aa0ae; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
        border-bottom: 1px dotted rgba(122, 150, 166, 0.25);
        margin-right: 0.2rem;
    }
    .cp-health-row .v { color: #d8eef8; text-align: right; white-space: nowrap; font-weight: 600; }
    .cp-health-foot {
        margin-top: 0.18rem; padding-top: 0.16rem;
        border-top: 1px solid rgba(0, 229, 255, 0.1);
        font-size: 0.6rem; color: #00FFB3; letter-spacing: 0.04em;
    }

    /* filter value readout */
    .cp-filter-val {
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.62rem; color: #00E5FF; letter-spacing: 0.04em;
        margin: -0.05rem 0 0.08rem 0;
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

# ── Control Panel session defaults ───────────────────────────────────────
_CP_DEFAULTS = {
    "cp_profile": "Full DFIR",
    "cp_enable_llm": True,
    "cp_enable_special": True,
    "cp_enable_yara": True,
    "cp_enable_hash_ioc": True,
    "cp_enable_diagnosis": True,
    "cp_min_severity": "low",
    "cp_min_confidence": 0.0,
}
for _k, _v in _CP_DEFAULTS.items():
    if _k not in st.session_state:
        st.session_state[_k] = _v

_SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3, "info": 0}


def _pipeline_options() -> dict:
    """Build AnalysisRequest.options from Control Panel state."""
    return {
        "enable_llm": bool(st.session_state.get("cp_enable_llm", True)),
        "enable_special": bool(st.session_state.get("cp_enable_special", True)),
        "enable_yara": bool(st.session_state.get("cp_enable_yara", True)),
        "enable_hash_ioc": bool(st.session_state.get("cp_enable_hash_ioc", True)),
        "enable_diagnosis": bool(st.session_state.get("cp_enable_diagnosis", True)),
    }


def _apply_profile(profile: str) -> None:
    """Map investigation profile → engine toggles (risk stays deterministic)."""
    # (llm, special, yara, hash_ioc, diagnosis)
    presets = {
        "Full DFIR": (True, True, True, True, True),
        "Quick Triage": (False, True, False, True, False),
        "Threat Hunting": (True, True, True, True, True),
        "Malware Analysis": (True, True, True, True, True),
        "Threat Intelligence": (False, False, False, True, False),
    }
    aliases = {
        "Fast": "Quick Triage",
        "Rules only": "Threat Intelligence",
        "Malware focus": "Malware Analysis",
    }
    profile = aliases.get(profile, profile)
    llm, special, yara, hash_ioc, dx = presets.get(profile, presets["Full DFIR"])
    st.session_state.cp_enable_llm = llm
    st.session_state.cp_enable_special = special
    st.session_state.cp_enable_yara = yara
    st.session_state.cp_enable_hash_ioc = hash_ioc
    st.session_state.cp_enable_diagnosis = dx


def _passes_view_filters(severity: str | None, confidence: float | None) -> bool:
    min_sev = str(st.session_state.get("cp_min_severity") or "low").lower()
    min_conf = float(st.session_state.get("cp_min_confidence") or 0.0)
    sev = str(severity or "low").lower()
    if _SEV_RANK.get(sev, 0) < _SEV_RANK.get(min_sev, 0):
        return False
    try:
        conf = float(confidence if confidence is not None else 0.0)
    except (TypeError, ValueError):
        conf = 0.0
    return conf >= min_conf


with st.sidebar:
    st.markdown(
        (
            '<div class="cp-header">'
            '<div class="cp-brand">ATHENA DFIR</div>'
            '<div class="cp-title">CONTROL PANEL</div>'
            '<div class="cp-sub">mission control · local-first</div>'
            '<div class="cp-domains">DFIR · SOC · THREAT INTEL · KNOWLEDGE GRAPH</div>'
            "</div>"
        ),
        unsafe_allow_html=True,
    )

    def _cp_switch(label: str, key: str) -> None:
        """Cyan/gray engine switch — never uses Streamlit red toggle."""
        on = bool(st.session_state.get(key, True))
        lab, ctl = st.columns([3.2, 1.15], gap="small")
        with lab:
            st.markdown(f'<div class="cp-sw-lab">{label}</div>', unsafe_allow_html=True)
        with ctl:
            if st.button(
                "ON" if on else "OFF",
                key=f"swbtn_{key}",
                type="primary" if on else "secondary",
                use_container_width=True,
            ):
                st.session_state[key] = not on
                st.rerun()

    # ── SITUATION REPORT (only with active case) ─────────────────────────
    _last_sr = st.session_state.get("last_result")
    if _last_sr and _last_sr.get("status") != "error":
        st.markdown('<div class="cp-section">Situation Report</div>', unsafe_allow_html=True)
        _rk = _last_sr.get("risk") or {}
        _lvl = str(_rk.get("level") or "n/a").upper()
        _findings_sr = _last_sr.get("findings") or []
        _iocs_sr = _last_sr.get("iocs") or []
        _dx = _last_sr.get("diagnosis") or {}
        _hyps = _dx.get("hypotheses") or []
        _conf = None
        if _hyps:
            _lead = next(
                (h for h in _hyps if h.get("hypothesis_id") == _dx.get("leading_hypothesis_id")),
                _hyps[0],
            )
            try:
                _conf = float(_lead.get("confidence") or 0)
            except (TypeError, ValueError):
                _conf = None
        if _conf is None and _findings_sr:
            try:
                _vals = [float(f.get("confidence") or 0) for f in _findings_sr[:20]]
                _conf = sum(_vals) / max(len(_vals), 1)
            except (TypeError, ValueError):
                _conf = None
        _conf_s = f"{int(round(_conf * 100))}%" if _conf is not None else "—"
        _lvl_cls = re.sub(r"[^a-z]", "", _lvl.lower())
        _sit = (
            '<div class="cp-sitrep">'
            f'<div class="cp-sitrep-row"><span class="k">Risk Level</span>'
            f'<span class="v {_lvl_cls}">{_lvl}</span></div>'
            f'<div class="cp-sitrep-row"><span class="k">Confidence</span>'
            f'<span class="v">{_conf_s}</span></div>'
            f'<div class="cp-sitrep-row"><span class="k">Findings</span>'
            f'<span class="v">{len(_findings_sr)}</span></div>'
            f'<div class="cp-sitrep-row"><span class="k">IOC</span>'
            f'<span class="v">{len(_iocs_sr)}</span></div>'
            '<div class="cp-sitrep-row"><span class="k">Status</span>'
            '<span class="v investigating">Investigating</span></div>'
            "</div>"
        )
        st.markdown(_sit, unsafe_allow_html=True)

    # ── PIPELINE ─────────────────────────────────────────────────────────
    st.markdown('<div class="cp-section">Pipeline</div>', unsafe_allow_html=True)
    _profiles = [
        "Full DFIR",
        "Quick Triage",
        "Threat Hunting",
        "Malware Analysis",
        "Threat Intelligence",
    ]
    _legacy = {
        "Fast": "Quick Triage",
        "Rules only": "Threat Intelligence",
        "Malware focus": "Malware Analysis",
    }
    if st.session_state.cp_profile in _legacy:
        st.session_state.cp_profile = _legacy[st.session_state.cp_profile]
    _prof_idx = (
        _profiles.index(st.session_state.cp_profile)
        if st.session_state.cp_profile in _profiles
        else 0
    )
    profile = st.selectbox(
        "Profilo indagine",
        _profiles,
        index=_prof_idx,
        key="cp_profile_select",
    )
    if profile != st.session_state.cp_profile:
        st.session_state.cp_profile = profile
        _apply_profile(profile)

    _opts_live = _pipeline_options()
    _chip = (
        ("LLM", _opts_live["enable_llm"]),
        ("Special", _opts_live["enable_special"]),
        ("YARA", _opts_live["enable_yara"]),
        ("HashIOC", _opts_live["enable_hash_ioc"]),
        ("Dx", _opts_live["enable_diagnosis"]),
    )
    _chips_html = "".join(
        '<span class="cp-chip {0}">{1}</span>'.format("on" if on else "off", lab)
        for lab, on in _chip
    )
    st.markdown(
        '<div class="cp-hint">Motori attivi</div><div class="cp-engines">{0}</div>'.format(_chips_html),
        unsafe_allow_html=True,
    )

    # ── ANALYSIS SETTINGS ────────────────────────────────────────────────
    st.markdown('<div class="cp-section">Analysis Settings</div>', unsafe_allow_html=True)
    _cp_switch("LLM Narrative", "cp_enable_llm")
    _cp_switch("Special Detectors", "cp_enable_special")
    _cp_switch("YARA Local", "cp_enable_yara")
    _cp_switch("Hash → KG IOC", "cp_enable_hash_ioc")
    _cp_switch("Differential Diagnosis", "cp_enable_diagnosis")
    st.markdown(
        '<div class="cp-hint">Risk deterministico · LLM solo narrativa</div>',
        unsafe_allow_html=True,
    )

    # ── VIEW FILTERS ─────────────────────────────────────────────────────
    st.markdown('<div class="cp-section">View Filters</div>', unsafe_allow_html=True)
    _sev_opts = ["low", "medium", "high", "critical"]
    _sev_labels = {"low": "LOW", "medium": "MED", "high": "HIGH", "critical": "CRIT"}
    st.select_slider(
        "Severity",
        options=_sev_opts,
        format_func=lambda x: _sev_labels.get(x, str(x).upper()),
        key="cp_min_severity",
        label_visibility="visible",
    )
    if "cp_min_confidence_pct" not in st.session_state:
        st.session_state.cp_min_confidence_pct = int(
            round(float(st.session_state.get("cp_min_confidence") or 0.0) * 100)
        )
    st.slider(
        "Confidence",
        min_value=0,
        max_value=100,
        step=5,
        key="cp_min_confidence_pct",
        format="%d%%",
    )
    st.session_state.cp_min_confidence = float(st.session_state.cp_min_confidence_pct) / 100.0

    # ── CASE STATUS ──────────────────────────────────────────────────────
    st.markdown('<div class="cp-section">Case Status</div>', unsafe_allow_html=True)
    _last = st.session_state.get("last_result")
    if _last and _last.get("status") != "error":
        _risk = _last.get("risk") or {}
        _src = _last.get("source_file") or _last.get("file") or "case"
        try:
            _src_name = Path(str(_src)).name
        except Exception:
            _src_name = str(_src)
        st.markdown(
            (
                '<div class="cp-case">'
                f'<div class="case-name">{_src_name}</div>'
                '<div class="case-meta">'
                f"<b>Risk:</b> {str(_risk.get('level', 'n/a')).upper()}&nbsp;&nbsp;"
                f"<b>Findings:</b> {len(_last.get('findings') or [])}&nbsp;&nbsp;"
                f"<b>IOC:</b> {len(_last.get('iocs') or [])}"
                "</div></div>"
            ),
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<div class="cp-case"><span class="case-empty">No active case</span></div>',
            unsafe_allow_html=True,
        )
    c_clear, c_demo = st.columns(2)
    with c_clear:
        if st.button("Clear", use_container_width=True, type="secondary"):
            st.session_state.pop("last_result", None)
            st.rerun()
    with c_demo:
        if st.button("Demo", use_container_width=True, type="secondary"):
            st.session_state["cp_run_demo"] = True
            st.rerun()

    # ── PULSE ────────────────────────────────────────────────────────────
    st.markdown('<div class="cp-section">Pulse</div>', unsafe_allow_html=True)
    tech_n = len(getattr(orch.kg, "techniques", {}) or {})
    rules_n = len(getattr(orch.correlator, "rules", []) or [])
    try:
        from athena.engines.soc.detectors.yara_scan import YaraDetector

        _yi = YaraDetector().info()
        _yst = str(_yi.get("status") or "n/d")
        if _yst == "ok":
            _yara_val, _yara_dot = "Ready", "ok"
        elif _yst in {"yara_not_installed", "no_rules", "rules_dir_missing", "disabled"}:
            _yara_val, _yara_dot = "Optional", "warn"
        else:
            _yara_val, _yara_dot = _yst[:18], "warn"
    except Exception:
        _yara_val, _yara_dot = "Optional", "off"
    try:
        _hn = sum(
            1
            for n in orch.kg.iter_iocs()
            if (n.get("properties") or {}).get("type") in {"md5", "sha1", "sha256"}
        )
    except Exception:
        _hn = 0

    _kg_n = int(kg_stats.get("node_count", 0) or 0)
    _kg_e = int(kg_stats.get("edge_count", 0) or 0)
    _kg_dot = "ok" if _kg_n > 0 else "warn"
    _mitre_dot = "ok" if tech_n > 0 else "warn"
    _mitre_val = "Active" if tech_n > 0 else "Seed"
    _opts_now = _pipeline_options()
    _mod_on = sum(1 for v in _opts_now.values() if v)
    _mod_tot = len(_opts_now)
    _ioc_dot = "ok" if _hn else "off"

    _health = (
        '<div class="cp-health">'
        '<div class="cp-health-row"><span class="cp-dot {0}"></span>'
        '<span class="k">KG Ready</span><span class="v">{1}n / {2}e</span></div>'
        '<div class="cp-health-row"><span class="cp-dot ok"></span>'
        '<span class="k">Detection Rules</span><span class="v">{3}</span></div>'
        '<div class="cp-health-row"><span class="cp-dot {4}"></span>'
        '<span class="k">MITRE Coverage</span><span class="v">{5}</span></div>'
        '<div class="cp-health-row"><span class="cp-dot {6}"></span>'
        '<span class="k">YARA</span><span class="v">{7}</span></div>'
        '<div class="cp-health-row"><span class="cp-dot {8}"></span>'
        '<span class="k">IOC Indexed</span><span class="v">{9}</span></div>'
        '<div class="cp-health-foot">Modules Active: {10}/{11}</div>'
        "</div>"
    ).format(
        _kg_dot,
        _kg_n,
        _kg_e,
        rules_n,
        _mitre_dot,
        _mitre_val,
        _yara_dot,
        _yara_val,
        _ioc_dot,
        _hn,
        _mod_on,
        _mod_tot,
    )
    st.markdown(_health, unsafe_allow_html=True)

enable_llm = bool(st.session_state.get("cp_enable_llm", True))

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
    findings_all = result.get("findings") or []
    evidence = result.get("evidence") or []
    forensic = result.get("forensic") or {}
    graph = result.get("graph") or {}
    iocs = result.get("iocs") or []
    suggestions = result.get("mitre_suggestions") or []
    narrative = expl.get("narrative") or {}

    # View filters from Control Panel (display only — exports stay full-fidelity)
    findings = [
        f
        for f in findings_all
        if _passes_view_filters(f.get("severity"), f.get("confidence"))
    ]
    special_all = result.get("special_hits") or []
    special_hits_view = [
        h
        for h in special_all
        if _passes_view_filters(h.get("severity"), h.get("confidence"))
    ]

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Eventi", result.get("events_parsed", 0))
    c2.metric(
        "Findings",
        f"{len(findings)}/{len(findings_all)}"
        if len(findings) != len(findings_all)
        else len(findings_all),
    )
    c3.metric("MITRE", len(suggestions))
    c4.metric("IOC", len(iocs))
    c5.metric("Rischio", f"{risk.get('level', expl.get('risk_level', 'n/a'))} ({risk.get('score', 0)})")
    if len(findings) != len(findings_all):
        st.caption(
            f"Vista filtrata Control Panel: {len(findings)}/{len(findings_all)} findings "
            f"(sev≥{st.session_state.get('cp_min_severity')} · conf≥{st.session_state.get('cp_min_confidence')})"
        )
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
        if special_hits_view:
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
                    for h in special_hits_view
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
    _pipe = _pipeline_options()
    _active = [k.replace("enable_", "") for k, v in _pipe.items() if v]
    st.caption(
        "Control Panel → " + (" · ".join(_active) if _active else "solo rules YAML")
    )
    uploaded = st.file_uploader("File case", type=["json", "xml"])
    col_a, col_b = st.columns([1, 1])
    with col_a:
        run = st.button("▶️ AVVIA ANALISI DFIR", type="primary", use_container_width=True)
    with col_b:
        demo = st.button("🧪 Demo test_advanced.json", use_container_width=True)

    # Demo from CASE tab or Control Panel sidebar
    if demo or st.session_state.pop("cp_run_demo", False):
        demo_path = Path(__file__).resolve().parent / "test_advanced.json"
        if not demo_path.exists():
            st.error("test_advanced.json non trovato")
        else:
            with st.spinner("Analisi demo (Control Panel options)..."):
                req = AnalysisRequest(
                    intent=Intent.ANALYZE_LOGS,
                    raw_input=str(demo_path),
                    options=_pipeline_options(),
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
                        options=_pipeline_options(),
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
