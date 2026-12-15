# Athena — Demo script (10–12 min)

**One-liner:** *Local DFIR copilot that does differential diagnosis (multi-hypothesis + what-if), not another alert dump.*

---

## Before you start (2 min)

```bash
cd Athena
.venv\Scripts\activate          # Windows
pip install -r requirements.txt
pip install -e .
streamlit run app.py
```

Optional second terminal:

```bash
athena serve --port 8080        # API docs → http://127.0.0.1:8080/docs
athena eval                     # show measurable DDX quality
```

Fixtures ready in repo root:
- `test_ai_agent_case.json` — **wow case** (Cursor/agent → encoded PS + secrets)
- `test_windows_security_dns.json` — multi-source (Security + DNS + Sysmon)
- `test_advanced.json` / `test_sqli_malware.json` — classic SOC

---

## Storyboard

### 1. Positioning (45 sec)
> Athena does **not** replace CrowdStrike/Sentinel.  
> It sits **on top of the logs you already have** and answers:  
> *which explanations compete, which evidence holds, have we seen this before — 100% local.*

### 2. UI — analyze AI-agent case (3 min)
1. Open Streamlit → upload / path `test_ai_agent_case.json`
2. Show **risk + special detectors** (ai_agent_abuse)
3. Open **DIAGNOSI / DDX**:
   - competing hypotheses
   - leading = `ai_agent_mediated` (or malware/lolbin family)
   - **contribution** bars
4. Run **what-if**: drop top support claim → show confidence drop / leader flip
5. Point: *LLM does not rank — scoring is deterministic*

### 3. Workbench + audit (2 min)
```bash
athena cases open test_ai_agent_case.json --title "Demo AI-agent"
athena cases note <case_id> "Suspected MCP/tool abuse"
athena cases status <case_id> in_progress --reason "triage"
athena cases audit <case_id> --verify
athena cases package <case_id> -o demo_pkg.zip --redact
```
Show: hash-chained audit + redacted package (no raw user/IP leak).

### 4. Memory “already seen” (1 min)
```bash
athena memory similar test_ai_agent_case.json --persist
athena memory list
```

### 5. Multi-source (1 min)
Analyze `test_windows_security_dns.json` — Security 4624/4688 + DNS + process.

### 6. API for SOC integration (45 sec)
Open `http://127.0.0.1:8080/docs` → `POST /analyze` on `test.json`.

### 7. Close (30 sec)
> **Unifies** detection + forensics-lite + PE/AI-agent + memory + case reasoning  
> under one **evidence-first differential diagnosis** core.  
> Local. Explainable. Auditabile. Ready for IR handoff (JSON/MD/STIX/package).

---

## If something breaks

| Symptom | Fix |
|---|---|
| Import errors | `pip install -e .` inside `.venv` |
| MITRE slow/missing | OK — seed graph works; `enterprise-attack.json` is gitignored |
| YARA missing | Optional; detectors skip gracefully |
| Port 8501 busy | `streamlit run app.py --server.port 8502` |
| Eval fails | `athena eval` should be 3/3; rerun tests: `pytest tests -q` |

---

## Do **not** claim in the room
- “Better detection than CrowdStrike”
- “Automatic APT attribution”
- “AI closes tickets alone”
- “Full reverse engineering lab”

**Do claim:** multi-hypothesis, what-if, local memory, audit trail, redaction, API, AI-agent hypothesis.
