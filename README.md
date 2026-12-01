# ATHENA

*Local Cyber Intelligence Copilot for SOC, OSINT & Threat Intelligence*

Athena è una piattaforma locale di Cyber Intelligence progettata per supportare analisti SOC, Threat Hunter, Incident Responder e analisti di Cyber Threat Intelligence.  
Il sistema opera interamente in locale, senza dipendenze cloud obbligatorie, e combina un Knowledge Graph strutturato con capacità di analisi e spiegazione.

## Abstract

Athena affronta il problema della trasformazione di dati grezzi di sicurezza (log, IOC, intelligence) in insight azionabili e spiegabili.  
A differenza di soluzioni basate esclusivamente su Large Language Model, Athena adotta un’architettura ibrida in cui un Knowledge Graph costituisce la fonte primaria di conoscenza strutturata (MITRE ATT&CK, CVE, regole di detection), mentre i modelli linguistici vengono utilizzati per sintesi, interpretazione e spiegazione.

Questo approccio riduce le allucinazioni, migliora la tracciabilità delle conclusioni e consente l’aggiornamento continuo della base di conoscenza senza necessità di riaddestrare i modelli.

## Architettura
```
User
│
▼
Interaction Layer (CLI / API)
│
▼
Orchestrator
│
├── SOC Engine
├── OSINT Engine
├── Threat Intelligence Engine
│
▼
Knowledge Graph Core
│
├── MITRE ATT&CK
├── CVE / CISA KEV
├── Sigma / YARA
├── IOC Database
│
▼
LLM Core + Explainability Engine
```
### Principi di progettazione

- *Local-first*: nessuna dipendenza cloud obbligatoria
- *Explainability*: ogni risultato è accompagnato da evidenze tracciabili
- *Knowledge-centric*: il Knowledge Graph è la fonte di verità per le correlazioni
- *Modularità*: ogni componente può essere sviluppato e sostituito indipendentemente
- *Aggiornabilità*: la base di conoscenza può essere aggiornata senza riaddestrare i modelli

## Funzionalità attuali

- Interfaccia a riga di comando (CLI)
- Knowledge Graph con ingestione di MITRE ATT&CK
- Ricerca di technique per ID e per nome
- Orchestrator per il routing delle richieste
- Parser base per eventi Sysmon (formato JSON)
- Architettura modulare estendibile

## Installazione

```bash
git clone https://github.com/Carmela91/Athena.git
cd athena
python -m venv .venv
source .venv/bin/activate        # Linux/macOS
# .venv\Scripts\activate         # Windows
pip install -e .
```
# Analisi di un file di log
athena analyze events.json

# Investigazione di un IOC o di una technique
athena investigate T1059
athena investigate 8.8.8.8

# Ricerca nel Knowledge Graph MITRE
athena mitre T1059.001
athena mitre-search powershell


# Roadmap
Versione             Obiettivi
v1                   CLI, MITRE ATT&CK, Parser Sysmon, Orchestrator
v2                   Integrazione Sentinel, OSINT Engine, Update Engine
v3                   Correlazione Threat Intelligence avanzata, RAG ibrido
v4                   Architettura distribuita, Multi-Agent
v5                   Athena OS (visione di lungo periodo)

# Stack tecnologico
Linguaggio: Python 3.10+

CLI: Typer

Knowledge Graph: implementazione custom (evoluzione prevista verso graph database)

LLM: Ollama (Qwen, Phi, Mistral, Llama)

Formati supportati: JSON (Sysmon), STIX/JSON (MITRE)

# Citazione
Se utilizzi Athena in un lavoro di ricerca, cita il repository:

@software{athena2026,
  title = {Athena: Local Cyber Intelligence Copilot},
  author = {Carmela Mandato},
  year = {2026},
  url = {https://github.com/Carmela91/Athena}
}

# Licenza
Da definire.

