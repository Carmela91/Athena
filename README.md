# ATHENA

**Local Cyber Intelligence Copilot for SOC, DFIR & Threat Intelligence**

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-TBD-lightgrey.svg)](#licenza)
[![Streamlit App](https://static.streamlit.io/badges/streamlit_badge_black_white.svg)](https://share.streamlit.io/Carmela91/athena/main/app.py)

> Web UI (Streamlit) · CLI · Knowledge Graph · Evidence-first detection · Differential Diagnosis · STIX export  
> **100% local-first** — no mandatory cloud calls

---

## Open the App

### Web UI (recommended)

```bash
git clone https://github.com/Carmela91/athena.git
cd athena
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
# source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
streamlit run app.py
```

Then open: **http://localhost:8501**

### One-click Streamlit Community Cloud

1. Go to [share.streamlit.io](https://share.streamlit.io/) and sign in with GitHub  
2. Deploy repository **`Carmela91/athena`**, branch **`main`**, main file **`app.py`**  
3. Public app URL will look like: `https://<name>.streamlit.app`

**Deploy / open entrypoint:**  
**https://share.streamlit.io/Carmela91/athena/main/app.py**

> After the first deploy, pin your live URL here (example):  
> `https://athena-dfir.streamlit.app` ← replace with your Streamlit Cloud URL

### CLI

```bash
athena analyze test_advanced.json --stix case.stix.json --report case.md
athena diagnose test_advanced.json -o case_dx.json
athena iocs import athena/data/iocs/local_hash_iocs.json
athena iocs list --type sha256
athena export-stix test_hash_ioc_case.json -o case.stix.json
```

---

## What Athena does

Athena turns raw security telemetry (Sysmon JSON/XML, hashes, command lines) into **actionable, explainable** findings without relying on a cloud LLM as the source of truth.

| Capability | Description |
|---|---|
| **SOC correlation** | Versioned YAML rules, process-tree / timeline sequences, LOLBin & persistence behaviors |
| **Special detectors** | SQLi heuristics, .NET/assembly/shellcode signals, optional **local YARA**, **hash→KG IOC** match |
| **Knowledge Graph** | SQLite KG (technique, IOC, detection rules, paths) — MITRE ingest + local IOC store |
| **Explainability** | Every finding has `evidence_refs` (event, field, token, rule) |
| **Differential Diagnosis** | Competing forensic hypotheses with support/contradict claims + counterfactual |
| **DFIR exports** | Markdown report, case JSON, **STIX 2.1** bundle |
| **LLM (optional)** | Local Ollama narrative *after* deterministic risk — cannot invent MITRE IDs |

### Unique angle: Differential Diagnosis Engine

Not just alerts: **ranked competing hypotheses** (malicious chain vs benign admin vs malware vs web exploit…), each with:

- weighted **support / contradict** claims  
- **missing evidence** checklist  
- **counterfactual** (“if I drop events X, does the chain still hold?”)  
- confidence **without LLM ranking**

---

## Architecture (simplified)

```text
Streamlit UI  /  CLI (Typer)
        │
        ▼
   Orchestrator
        │
        ├── Sysmon parser + forensics (timeline, process tree, IOC extract)
        ├── Correlation (YAML rules + sequences + behaviors)
        ├── Detectors (SQLi, assembly, YARA*, hash→KG)
        ├── Knowledge Graph (SQLite)
        ├── Explainability Engine (findings + evidence_refs)
        ├── Differential Diagnosis Engine
        ├── Risk scoring (deterministic breakdown)
        ├── Report / STIX export
        └── Ollama LLM (optional narrative)
```

\* YARA requires optional extra: `pip install -e ".[yara]"`

---

## Install

```bash
git clone https://github.com/Carmela91/athena.git
cd athena
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
# optional:
pip install -e ".[yara]"
```

### MITRE ATT&CK data (optional but recommended)

Place official Enterprise ATT&CK STIX JSON as `enterprise-attack.json` in the repo root  
(download from [MITRE ATT&CK](https://github.com/mitre-attack/attack-stix-data)).

Fast mode without MITRE file:

```bash
# Windows PowerShell
$env:ATHENA_SKIP_MITRE="1"
# Linux/macOS
export ATHENA_SKIP_MITRE=1
```

---

## Usage cheatsheet

### Streamlit tabs
- **CASE / LOG** — upload Sysmon JSON/XML, metrics, findings, timeline, process tree, IOC, export  
- **DIAGNOSI** — differential hypotheses + counterfactual  
- **MITRE / IOC** — technique & IOC lookup  
- **KNOWLEDGE GRAPH** — local graph stats / paths  

### CLI highlights

```bash
athena analyze events.json --json case.json --report case.md --stix case.stix.json
athena diagnose events.json -o case_dx.json --stix case_dx.stix.json
athena iocs import my_hashes.json
athena iocs export -o athena_iocs_export.json
athena mitre T1059.001
athena mitre-search powershell
```

### Demo fixtures included
- `test_advanced.json` — multi-stage LOLBin / persistence chain  
- `test_sqli_malware.json` — SQLi + assembly/shellcode signals  
- `test_hash_ioc_case.json` — hash IOC match demo  

---

## Tests

```bash
export ATHENA_SKIP_MITRE=1 ATHENA_OFFLINE_LLM=1   # Windows: $env:...
pip install pytest
pytest tests -q
```

---

## Project layout

```text
app.py                      # Streamlit web app
athena/
  cli/                      # Typer CLI
  engines/soc/              # parser, correlation, forensics, detectors
  hypotheses/               # Differential Diagnosis Engine
  knowledge/                # SQLite Knowledge Graph + evidence store
  explainability/           # findings + evidence_refs
  iocs/                     # IOC import/export
  export/                   # STIX 2.1 bundle
  data/rules/               # versioned YAML detections
  data/yara/                # local YARA rules
  data/iocs/                # seed hash IOC JSON
tests/
requirements.txt            # Streamlit Cloud + pip
```

---

## Design principles

- **Local-first / air-gap friendly**  
- **Evidence-first** — conclusions carry `evidence_refs`  
- **KG-centric** — LLM explains, does not invent facts  
- **Modular** — detectors and engines are replaceable  
- **Exportable** — Markdown, JSON case, STIX 2.1  

---

## Roadmap (high level)

| Version | Focus |
|---|---|
| **v1 (now)** | CLI + Streamlit, Sysmon, MITRE/KG, correlation, detectors, DDE, STIX |
| **v2** | Update engine (MITRE/CVE/Sigma), richer TI/OSINT plugins |
| **v3** | Hybrid graph search, learning loop (TP/FP → local weights) |
| **v4+** | Multi-agent / distributed (long-term) |

---

## Stack

- Python 3.10+  
- Streamlit · Typer · Pydantic · Rich · PyYAML  
- SQLite Knowledge Graph  
- Optional: Ollama, yara-python  

---

## Citation

```bibtex
@software{athena2026,
  title  = {Athena: Local Cyber Intelligence Copilot},
  author = {Carmela Mandato},
  year   = {2026},
  url    = {https://github.com/Carmela91/athena}
}
```

---

## License

TBD (to be defined by the author).

---

## Links

| Resource | URL |
|---|---|
| **GitHub repository** | https://github.com/Carmela91/athena |
| **Web app entry (Streamlit)** | https://share.streamlit.io/Carmela91/athena/main/app.py |
| **Local UI** | http://localhost:8501 (after `streamlit run app.py`) |
