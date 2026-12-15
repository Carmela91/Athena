# ATHENA

**Local Cyber Intelligence Copilot for SOC, DFIR & Threat Intelligence**

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-TBD-lightgrey.svg)](#license)
[![Streamlit App](https://static.streamlit.io/badges/streamlit_badge_black_white.svg)](https://share.streamlit.io/Carmela91/Athena/main/app.py)

> Web UI (Streamlit) · CLI · Knowledge Graph · Evidence-first detection  
> **Differential Diagnosis v2** · **Local CTI Memory** · STIX export  
> **100% local-first** — no mandatory cloud calls

---

## Open the App

### Web UI (recommended)

```bash
git clone https://github.com/Carmela91/Athena.git
cd Athena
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
2. Deploy repository **`Carmela91/Athena`**, branch **`main`**, main file **`app.py`**  
3. Public app URL will look like: `https://<name>.streamlit.app`

**Deploy / open entrypoint:**  
**https://share.streamlit.io/Carmela91/Athena/main/app.py**
**https://athena.streamlit.app**

### CLI

```bash
athena analyze test_advanced.json --stix case.stix.json --report case.md
athena diagnose test_advanced.json -o case_dx.json
athena iocs import athena/data/iocs/local_hash_iocs.json
athena iocs list --type sha256
athena export-stix test_hash_ioc_case.json -o case.stix.json
athena memory list
athena memory similar test_advanced.json --persist
athena memory purge --yes
athena cases open test_ai_agent_case.json
athena cases audit <case_id> --verify
athena cases package <case_id> -o pkg.zip --redact
athena eval
athena serve --port 8080
athena redact-file case.json -o case_redacted.json
```

### Local REST API

```bash
athena serve --host 127.0.0.1 --port 8080
# docs: http://127.0.0.1:8080/docs
# POST /analyze  POST /diagnose  GET /cases  GET /memory/similar  GET /eval/run
```

---

## What Athena does

Athena turns raw security telemetry (Sysmon JSON/XML, hashes, command lines) into **actionable, explainable** findings without relying on a cloud LLM as the source of truth.

| Capability | Description |
|---|---|
| **SOC correlation** | Versioned YAML rules, process-tree / timeline sequences, LOLBin & persistence behaviors |
| **Multi-source ingest** | Sysmon + **Windows Security** (4624/4625/4688) + **DNS** query events → unified normalizer |
| **Special detectors** | SQLi, assembly/shellcode, PE triage, AI-agent abuse, optional **local YARA**, **hash IOC** |
| **Knowledge Graph** | SQLite KG (technique, IOC, detection rules, paths, **case memory**) — MITRE + local IOC |
| **Explainability** | Every finding has `evidence_refs` (event, field, token, rule) |
| **Differential Diagnosis v2** | Competing hypotheses + contribution + what-if + DDX graph + storyboard + hunt |
| **Local CTI Memory** | Case fingerprints on SQLite KG; cross-case similarity |
| **Case Workbench** | Status, notes, TP/FP weights, what-if history, package ZIP |
| **Audit trail** | Append-only hash-chained log of analyst actions |
| **Privacy redaction** | Export with user/host/IP/path masking (`--redact`) |
| **Eval pack** | Golden cases + DDX metrics (`athena eval`) |
| **REST API** | Local FastAPI: `/analyze`, `/diagnose`, `/cases`, `/memory`, `/eval` |
| **DFIR exports** | Markdown report, case JSON, **STIX 2.1** bundle |
| **LLM (optional)** | Local Ollama narrative *after* deterministic risk — never ranks hypotheses |

---

## Unique angle: Evidence-based Differential Diagnosis (DDX v2)

Most DFIR tools try to say: *here is the answer*.  
Athena says: *here are all plausible explanations, and why one is stronger.*

Not just alerts — **ranked competing hypotheses** (malicious chain vs benign admin vs malware vs web exploit), each with:

- weighted **support / contradict** claims
- **confidence contribution bars** (leave-one-out: which evidence drives the score?)
- **interactive counterfactual / what-if** (drop a claim then all confidences recompute; detect **leader flip**)
- **DDX graph** (hypothesis <- claim <- events + missing gaps; ASCII + Mermaid)
- **attack storyboard** + **evidence-anchored forensic narrative** (not free-form LLM summary)
- **threat hunting assistant** + next-likely ATT&CK steps (analytical priors)
- confidence **without LLM ranking**

> Design thesis: the LLM is a *judge/narrator*, never an *oracle*.

### Local CTI Memory

After each analysis Athena can:

1. Build a deterministic **case fingerprint** (MITRE, hashes, network IOC, sequences, behaviors, phases, leading hypothesis)
2. Rank **similar past cases** (Jaccard-weighted; exact hash overlap boosted)
3. Persist the case on the local Knowledge Graph (`node_type=case`)

Example: *Case Similarity 82% — shared TTP T1059.001 / T1547.001 · shared LOLBin sequence*

---

## Architecture (simplified)

```text
Streamlit Control Panel  /  CLI (Typer)
              |
              v
         Orchestrator
              |
              |-- Sysmon parser + forensics (timeline, process tree, IOC extract)
              |-- Correlation (YAML rules + sequences + behaviors)
              |-- Detectors (SQLi, assembly, YARA*, hash->KG)
              |-- Knowledge Graph (SQLite)
              |-- Explainability Engine (findings + evidence_refs)
              |-- Differential Diagnosis Engine v2
              |     |-- contribution (leave-one-out)
              |     |-- what-if / counterfactual
              |     |-- DDX graph
              |     |-- storyboard + narrator
              |     +-- hunting + next-likely steps
              |-- Local CTI Memory (fingerprint + similarity)
              |-- Risk scoring (deterministic breakdown)
              |-- Report / STIX export
              +-- Ollama LLM (optional narrative)
```

\* YARA requires optional extra: `pip install -e ".[yara]"`

---

## Install

```bash
git clone https://github.com/Carmela91/Athena.git
cd Athena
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

### Streamlit — Control Panel (sidebar)

- **Pulse** — KG / MITRE / rules / YARA / hash IOC / CTI memory counters
- **Motori attivi** — live badges for Correlation, DDX, CTI Memory, Special, YARA, Hash IOC, LLM
- **Analysis Settings** — toggles wired into the pipeline (risk stays deterministic)

### Streamlit tabs

- **CASE / LOG** — upload Sysmon JSON/XML, metrics, findings, timeline, process tree, IOC, export
- **DIAGNOSI** — DDX v2 sub-tabs:
  - Ranking + Contribution
  - What-If Counterfactual
  - DDX Graph
  - Storyboard + Narrativa
  - Hunt + Next steps
  - **CTI Memory**
- **MITRE / IOC** — technique & IOC lookup
- **KNOWLEDGE GRAPH** — local graph stats / paths
- **METODO** — design principles (LLM as judge, not oracle)

### CLI highlights

```bash
athena analyze events.json --json case.json --report case.md --stix case.stix.json
athena diagnose events.json -o case_dx.json --stix case_dx.stix.json
athena iocs import my_hashes.json
athena iocs export -o athena_iocs_export.json
athena mitre T1059.001
athena mitre-search powershell
athena memory list
athena memory similar events.json --top 5 --persist
athena memory purge --id case-xxxx --yes
```

### Demo fixtures included

- `test_advanced.json` — multi-stage LOLBin / persistence chain
- `test_sqli_malware.json` — SQLi + assembly/shellcode signals
- `test_hash_ioc_case.json` — hash IOC match demo

---

## Tests

```bash
export ATHENA_SKIP_MITRE=1 ATHENA_OFFLINE_LLM=1   # Windows: $env:ATHENA_SKIP_MITRE="1"; $env:ATHENA_OFFLINE_LLM="1"
pip install pytest
pytest tests -q
```

---

## Project layout

```text
app.py                         # Streamlit UI + Control Panel
athena/
  cli/                         # Typer CLI (analyze, diagnose, iocs, memory, ...)
  engines/soc/                 # parser, correlation, forensics, detectors
  hypotheses/                  # DDX v2
    engine.py                  # orchestrates diagnosis
    contribution.py            # leave-one-out confidence drivers
    whatif.py                  # interactive multi-hypothesis counterfactual
    graph_model.py             # DDX graph + Mermaid/ASCII
    narrator.py                # storyboard + evidence-anchored narrative
    hunting.py                 # hunt playbooks + next-likely steps
  knowledge/
    graph.py                   # SQLite Knowledge Graph
    case_memory.py             # Local CTI Memory fingerprints + similarity
    evidence_store.py
  explainability/              # findings + evidence_refs
  iocs/                        # IOC import/export
  export/                      # STIX 2.1 bundle
  report/                      # Markdown DFIR report (DDX + memory sections)
  data/rules/                  # versioned YAML detections
  data/yara/                   # local YARA rules
  data/iocs/                   # seed hash IOC JSON
tests/
  test_case_memory.py
  test_differential_diagnosis.py
  ...
requirements.txt
```

---

## Design principles

- **Local-first / air-gap friendly**
- **Evidence-first** — conclusions carry `evidence_refs`
- **KG-centric** — LLM explains, does not invent facts
- **Multi-hypothesis** — DDX shows competing explanations, not a single opaque score
- **Investigative memory** — similar past cases stay on-box
- **Modular** — detectors and engines are replaceable
- **Exportable** — Markdown, JSON case, STIX 2.1

---

## Roadmap (high level)

| Version | Focus |
|---|---|
| **v1.x (now)** | CLI + Streamlit Control Panel, Sysmon, MITRE/KG, correlation, detectors, **DDX v2**, **Local CTI Memory**, STIX |
| **v2** | Update engine (MITRE/CVE/Sigma), richer TI/OSINT plugins |
| **v3** | Hybrid graph search, learning loop (TP/FP to local weights) |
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
  url    = {https://github.com/Carmela91/Athena}
}
```

---

## License

TBD (to be defined by the author).

---

## Links

| Resource | URL |
|---|---|
| **GitHub repository** | https://github.com/Carmela91/Athena |
| **Web app entry (Streamlit)** | https://share.streamlit.io/Carmela91/Athena/main/app.py |
| **Local UI** | http://localhost:8501 (after `streamlit run app.py`) |

---

## Case Workbench (v1.x+)

Investigative lifecycle on top of DDX + CTI Memory:

- Case status: open / in_progress / closed / false_positive / true_positive
- Analyst notes + activity log
- Severity override (requires written reason)
- What-if history stored on the case + diff between two what-if runs
- Feedback TP/FP on claims updates **local explainable weight multipliers**
- Case package ZIP export (case.json, summary.md, diagnosis, fingerprint, whatif history)
- Case-vs-case diff (TTP/hash/sequences/leading hypothesis)

CLI:
```bash
athena cases open test_advanced.json --title demo
athena cases list
athena cases show <case_id>
athena cases status <case_id> true_positive --reason "confirmed chain"
athena cases note <case_id> "checked DNS"
athena cases package <case_id> -o demo.zip
athena cases diff <case_a> <case_b>
athena cases weights
```

UI tab: **WORKBENCH**
