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
    
if __name__ == "__main__":
    app()       