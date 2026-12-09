import typer
from athena.orchestrator.orchestrator import Orchestrator

app = typer.Typer(help="Athena - Local Cyber Intelligence Copilot")
orchestrator = Orchestrator()

@app.command()
def analyze(file: str):
    """Analizza un file di log"""
    result = orchestrator.handle("analyze", file=file)
    typer.echo(result)
    
@app.command()
def investigate(ioc: str):
    """Investiga un IOC (IP, dominio, hash...)"""
    result = orchestrator.handle("investigate", ioc=ioc)
    typer.echo(result) 
    
@app.command()
def mitre(tech_id: str):
    """Cerca una technique MITRE (es. T1059)"""
    from athena.knowledge.graph import KnowledgeGraph
    kg = KnowledgeGraph()
    kg.load_mitre("enterprise-attack.json")
    result = kg.get_technique(tech_id)
    if result:
        typer.echo(result)
    else:
        typer.echo(f"Technique {tech_id} non trovata")   
    
@app.command()
def mitre_search(keyword: str):
    """Cerca technique MITRE per nome (es. powershell, brute)"""
    from athena.knowledge.graph import KnowledgeGraph
    kg = KnowledgeGraph()
    kg.load_mitre("enterprise-attack.json")
    results = kg.search_by_name(keyword)
    if results:
        for r in results[:10]:  # mostra massimo 10
            typer.echo(f"{r['id']} - {r['name']}")
    else:
        typer.echo("Nessun risultato")
        
@app.command()
def report(file: str, output: str = "athena_report.md"):
    """Genera un report Markdown dell'analisi."""
    from athena.orchestrator.orchestrator import Orchestrator
    from athena.report.generator import ReportGenerator

    orch = Orchestrator()
    result = orch.handle("analyze", file=file)

    gen = ReportGenerator()
    gen.generate_markdown(result, output)
    print(f"Report generato: {output}")

@app.command()
def learn(source: str):
    """Aggiunge IOC o dati da un file JSON al knowledge base."""
    import json
    from pathlib import Path
    from athena.knowledge.graph import KnowledgeGraph

    kg = KnowledgeGraph()
    try:
        kg.load_mitre("enterprise-attack.json")
    except Exception:
        pass

    data = json.loads(Path(source).read_text(encoding="utf-8"))
    
    # Esempio semplice: se contiene "iocs"
    added = 0
    if "iocs" in data:
        for ioc in data["iocs"]:
            # Qui in futuro salveremo su file; per ora solo conferma
            added += 1
            print(f"Aggiunto IOC: {ioc}")

    print(f"Apprendimento completato. Elementi processati: {added}")            
    
if __name__ == "__main__":
    app()       