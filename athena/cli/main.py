"""Athena CLI — analyze, IOC import/export, STIX export."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

import typer
from rich import print as rprint
from rich.table import Table

app = typer.Typer(
    help="Athena - Local Cyber Intelligence Copilot (DFIR / SOC / TI)",
    no_args_is_help=True,
)
iocs_app = typer.Typer(help="Gestione IOC locali sul Knowledge Graph")
app.add_typer(iocs_app, name="iocs")
memory_app = typer.Typer(help="Local CTI Memory: fingerprint case e similarita")
app.add_typer(memory_app, name="memory")
cases_app = typer.Typer(help="Case Workbench: stato, note, what-if, feedback, package")
app.add_typer(cases_app, name="cases")


def _get_kg():
    from athena.knowledge.graph import KnowledgeGraph

    kg = KnowledgeGraph()
    try:
        kg.load_local_hash_iocs()
    except Exception:
        pass
    return kg


def _get_orch():
    from athena.orchestrator.orchestrator import Orchestrator

    return Orchestrator()


@app.command()
def analyze(
    file: str = typer.Argument(..., help="File log Sysmon JSON/XML"),
    stix: Optional[str] = typer.Option(
        None, "--stix", help="Esporta bundle STIX 2.1 su questo path"
    ),
    report_md: Optional[str] = typer.Option(
        None, "--report", help="Esporta report Markdown su questo path"
    ),
    json_out: Optional[str] = typer.Option(
        None, "--json", help="Salva AnalysisResult legacy JSON"
    ),
    enable_llm: bool = typer.Option(False, "--llm/--no-llm", help="Narrative LLM locale"),
):
    """Analizza un file di log (pipeline completa evidence-first)."""
    from athena.models.contracts import AnalysisRequest, Intent
    from athena.report.generator import ReportGenerator
    from athena.export.stix_export import export_stix_bundle

    orch = _get_orch()
    req = AnalysisRequest(
        intent=Intent.ANALYZE_LOGS,
        raw_input=file,
        options={"enable_llm": enable_llm},
    )
    result = orch.run(req)
    legacy = result.to_legacy_dict()

    rprint(
        f"[bold]status[/bold]={result.status}  "
        f"events={result.events_parsed}  "
        f"findings={len(result.findings)}  "
        f"risk={result.risk.level.value if hasattr(result.risk.level,'value') else result.risk.level} "
        f"({result.risk.score})"
    )
    if result.error:
        rprint(f"[red]error[/red]: {result.error}")

    # compact special hits
    special = result.special_hits or []
    if special:
        table = Table(title="Special detections")
        table.add_column("detector")
        table.add_column("rule")
        table.add_column("sev")
        table.add_column("token")
        for h in special[:20]:
            table.add_row(
                str(h.get("detector")),
                str(h.get("rule_id")),
                str(h.get("severity")),
                str(h.get("matched_token") or "")[:40],
            )
        rprint(table)

    if json_out:
        Path(json_out).write_text(
            json.dumps(legacy, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
        rprint(f"JSON case: {json_out}")

    if report_md:
        ReportGenerator().generate_markdown(result, report_md)
        rprint(f"Report MD: {report_md}")

    if stix:
        info = export_stix_bundle(result, stix)
        rprint(f"STIX bundle: {info['path']} objects={info['objects']}")


@app.command()
def investigate(ioc: str):
    """Investiga un IOC o technique MITRE (Txxxx)."""
    result = _get_orch().handle("investigate", ioc=ioc)
    rprint(result)


@app.command()
def mitre(tech_id: str):
    """Cerca una technique MITRE (es. T1059)."""
    kg = _get_kg()
    if not kg.techniques:
        try:
            kg.load_mitre("enterprise-attack.json")
        except Exception:
            pass
    result = kg.get_technique(tech_id)
    if result:
        rprint(result)
    else:
        rprint(f"Technique {tech_id} non trovata")


@app.command("mitre-search")
def mitre_search(keyword: str):
    """Cerca technique MITRE per nome."""
    kg = _get_kg()
    if not kg.techniques:
        try:
            kg.load_mitre("enterprise-attack.json")
        except Exception:
            pass
    results = kg.search_by_name(keyword)
    if not results:
        rprint("Nessun risultato")
        return
    for r in results[:15]:
        rprint(f"{r['id']} - {r['name']}")


@app.command()
def report(
    file: str,
    output: str = "athena_report.md",
    stix: Optional[str] = typer.Option(None, "--stix", help="Anche export STIX"),
):
    """Genera report Markdown (+ opzionale STIX) da analisi."""
    from athena.models.contracts import AnalysisRequest, Intent
    from athena.report.generator import ReportGenerator
    from athena.export.stix_export import export_stix_bundle

    orch = _get_orch()
    result = orch.run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=file,
            options={"enable_llm": False},
        )
    )
    ReportGenerator().generate_markdown(result, output)
    rprint(f"Report generato: {output}")
    if stix:
        info = export_stix_bundle(result, stix)
        rprint(f"STIX: {info['path']} objects={info['objects']}")


@app.command("export-stix")
def export_stix_cmd(
    case_json: str = typer.Argument(..., help="Case JSON Athena oppure file log da analizzare"),
    output: str = typer.Option("athena_case.stix.json", "--output", "-o"),
    name: Optional[str] = typer.Option(None, "--name", help="Nome report STIX"),
):
    """Esporta un bundle STIX 2.1 da case JSON o rieseguendo analyze su un log."""
    from athena.export.stix_export import export_stix_bundle
    from athena.models.contracts import AnalysisRequest, Intent

    path = Path(case_json)
    data = None
    if path.exists():
        try:
            raw = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(raw, dict) and (
                "findings" in raw or "mitre_suggestions" in raw or "special_hits" in raw
            ):
                data = raw
        except Exception:
            data = None

    if data is None:
        # treat as log file to analyze
        orch = _get_orch()
        result = orch.run(
            AnalysisRequest(
                intent=Intent.ANALYZE_LOGS,
                raw_input=str(path),
                options={"enable_llm": False},
            )
        )
        data = result

    info = export_stix_bundle(data, output, name=name)
    rprint(f"STIX bundle scritto: {info['path']} (objects={info['objects']})")


@app.command()
def learn(source: str):
    """Alias di `athena iocs import` (persiste sul KG)."""
    iocs_import(source)


@iocs_app.command("import")
def iocs_import(
    source: str = typer.Argument(..., help="JSON/TXT con IOC (hash/ip/domain/url)"),
):
    """Importa IOC locali nel Knowledge Graph (no cloud)."""
    from athena.iocs.manager import import_iocs_to_kg

    kg = _get_kg()
    stats = import_iocs_to_kg(kg, source)
    rprint(
        f"[green]Import OK[/green] parsed={stats['total_parsed']} "
        f"added={stats['added']} skipped={stats['skipped']} by_type={stats['by_type']}"
    )


@iocs_app.command("list")
def iocs_list(
    ioc_type: Optional[str] = typer.Option(None, "--type", "-t", help="md5|sha1|sha256|ip|domain|url"),
    limit: int = typer.Option(50, "--limit", "-n"),
):
    """Elenca IOC presenti nel KG locale."""
    from athena.iocs.manager import list_iocs

    rows = list_iocs(_get_kg(), ioc_type=ioc_type, limit=limit)
    if not rows:
        rprint("Nessun IOC")
        return
    table = Table(title=f"IOC locali ({len(rows)})")
    table.add_column("type")
    table.add_column("value")
    table.add_column("conf")
    table.add_column("source")
    table.add_column("tags")
    for r in rows:
        table.add_row(
            str(r.get("type")),
            str(r.get("value"))[:64],
            str(r.get("confidence")),
            str(r.get("source") or "")[:24],
            ",".join(r.get("tags") or [])[:24],
        )
    rprint(table)


@iocs_app.command("export")
def iocs_export(
    output: str = typer.Option("athena_iocs_export.json", "--output", "-o"),
    ioc_type: Optional[str] = typer.Option(None, "--type", "-t"),
):
    """Esporta IOC del KG in JSON Athena."""
    from athena.iocs.manager import export_iocs_json

    info = export_iocs_json(_get_kg(), output, ioc_type=ioc_type)
    rprint(f"Export IOC: {info['path']} count={info['count']}")




@app.command()
def diagnose(
    file: str = typer.Argument(..., help="Log Sysmon JSON/XML da analizzare"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Salva case+diagnosis JSON"),
    stix: Optional[str] = typer.Option(None, "--stix", help="Export STIX con ipotesi"),
):
    """Investigazione differenziale: ipotesi concorrenti, evidence pro/contro, counterfactual."""
    from athena.models.contracts import AnalysisRequest, Intent
    from athena.export.stix_export import export_stix_bundle

    result = _get_orch().run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=file,
            options={"enable_llm": False},
        )
    )
    dx = result.diagnosis or {}
    hyps = dx.get("hypotheses") or []
    rprint(
        f"[bold]Differential Diagnosis[/bold] id={dx.get('diagnosis_id')} "
        f"hypotheses={len(hyps)} status={result.status}"
    )
    table = Table(title="Ipotesi rankate")
    for col in ("#", "conf", "kind", "title", "sup", "con", "resilient"):
        table.add_column(col)
    for h in hyps:
        cf = h.get("counterfactual") or {}
        table.add_row(
            str(h.get("rank")),
            f"{float(h.get('confidence') or 0):.2f}",
            str(h.get("kind")),
            str(h.get("title") or "")[:46],
            str(h.get("support_score")),
            str(h.get("contradict_score")),
            str(cf.get("chain_resilient")),
        )
    rprint(table)

    lead = next((h for h in hyps if h.get("hypothesis_id") == dx.get("leading_hypothesis_id")), hyps[0] if hyps else None)
    if lead:
        rprint("[bold]Ipotesi guida — claims[/bold]")
        for c in (lead.get("claims") or [])[:8]:
            pol = c.get("polarity")
            mark = "+" if pol == "support" else "-"
            rprint(f"  {mark} ({c.get('weight')}) {c.get('statement')}")
        cf = lead.get("counterfactual") or {}
        rprint(
            f"Counterfactual drop={cf.get('dropped_event_indices')} "
            f"conf {cf.get('original_confidence')}→{cf.get('counterfactual_confidence')} "
            f"resilient={cf.get('chain_resilient')}"
        )
        rprint(cf.get("interpretation") or "")

    rprint("[bold]Priorità investigator[/bold]")
    for p in dx.get("investigator_priorities") or []:
        rprint(f"- {p}")

    rprint("[bold]Missing evidence[/bold]")
    for m in (dx.get("missing_evidence") or [])[:6]:
        rprint(f"- [{m.get('priority')}] {m.get('description')} → {m.get('suggested_action')}")

    if output:
        Path(output).write_text(
            json.dumps(result.to_legacy_dict(), indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
        rprint(f"Salvato: {output}")
    if stix:
        info = export_stix_bundle(result, stix, name="Athena differential diagnosis")
        rprint(f"STIX: {info['path']} objects={info['objects']}")


if __name__ == "__main__":
    app()


@memory_app.command("list")
def memory_list(limit: int = typer.Option(20, "--limit", "-n")):
    """Elenca i case memorizzati nella CTI memory locale."""
    from athena.knowledge.case_memory import CaseMemory

    mem = CaseMemory(_get_kg())
    cases = mem.list_cases(limit=limit)
    if not cases:
        rprint("[yellow]Memoria vuota[/yellow]")
        return
    table = Table(title=f"Local CTI Memory ({len(cases)})")
    table.add_column("case_id")
    table.add_column("source")
    table.add_column("kind")
    table.add_column("risk")
    table.add_column("mitre")
    for c in cases:
        table.add_row(
            str(c.get("case_id") or "")[:28],
            str(c.get("source_file") or "")[:24],
            str(c.get("leading_kind") or ""),
            str(c.get("risk_level") or ""),
            ",".join((c.get("mitre_ids") or [])[:4]),
        )
    rprint(table)


@memory_app.command("similar")
def memory_similar(
    file: str = typer.Argument(..., help="Log file da confrontare con la memoria"),
    top_k: int = typer.Option(5, "--top", "-k"),
    min_score: float = typer.Option(0.18, "--min-score"),
    persist: bool = typer.Option(False, "--persist/--no-persist"),
):
    """Trova case simili in memoria (opz. salva il case corrente)."""
    from athena.models.contracts import AnalysisRequest, Intent
    from athena.knowledge.case_memory import CaseMemory

    orch = _get_orch()
    result = orch.run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=file,
            options={
                "enable_llm": False,
                # avoid double-persist if orchestrator already remembers
                "persist_memory": False,
                "enable_memory": True,
            },
        )
    )
    mem = CaseMemory(orch.kg)
    report = mem.remember_and_match(result, persist=persist, top_k=top_k, min_score=min_score)
    sims = report.get("similar_cases") or []
    rprint("memory_size={} similar={}".format(report.get("memory_size"), len(sims)))
    if report.get("stored_case"):
        rprint("stored={}".format(report["stored_case"].get("case_id")))
    table = Table(title="Similar cases")
    table.add_column("pct")
    table.add_column("case")
    table.add_column("source")
    table.add_column("why")
    for s in sims:
        table.add_row(
            str(s.get("similarity_pct")),
            str(s.get("case_id") or "")[:24],
            str(s.get("source_file") or "")[:20],
            "; ".join((s.get("reasons") or [])[:2])[:60],
        )
    rprint(table)


@memory_app.command("purge")
def memory_purge(
    case_id: Optional[str] = typer.Option(None, "--id", help="Singolo case_id; omit = ALL"),
    yes: bool = typer.Option(False, "--yes", help="Conferma purge"),
):
    """Cancella uno o tutti i case dalla memoria locale."""
    if not yes:
        rprint("[red]Serve --yes per confermare[/red]")
        raise typer.Exit(code=1)
    from athena.knowledge.case_memory import CaseMemory

    n = CaseMemory(_get_kg()).purge(case_id)
    rprint(f"deleted={n}")


@cases_app.command("list")
def cases_list(limit: int = typer.Option(20, "--limit", "-n")):
    """Elenca i case del Case Workbench."""
    from athena.cases.workbench import CaseWorkbench

    rows = CaseWorkbench().list_cases(limit=limit)
    if not rows:
        rprint("[yellow]Nessun case[/yellow]")
        return
    table = Table(title=f"Case Workbench ({len(rows)})")
    for col in ("case_id", "status", "title", "source", "notes", "whatif", "fb"):
        table.add_column(col)
    for c in rows:
        table.add_row(
            str(c.get("case_id") or "")[:22],
            str(c.get("status") or ""),
            str(c.get("title") or "")[:28],
            str(c.get("source_file") or "")[:20],
            str(c.get("notes_count") or 0),
            str(c.get("whatif_count") or 0),
            str(c.get("feedback_count") or 0),
        )
    rprint(table)


@cases_app.command("open")
def cases_open(
    file: str = typer.Argument(..., help="Log da analizzare e salvare come case"),
    title: Optional[str] = typer.Option(None, "--title"),
    analyst: str = typer.Option("analyst", "--analyst"),
):
    """Analizza un log e crea un case nel Workbench."""
    from athena.models.contracts import AnalysisRequest, Intent
    from athena.cases.workbench import CaseWorkbench

    orch = _get_orch()
    result = orch.run(
        AnalysisRequest(
            intent=Intent.ANALYZE_LOGS,
            raw_input=file,
            options={"enable_llm": False},
        )
    )
    case = CaseWorkbench().create_from_analysis(result, title=title, analyst=analyst)
    rprint(f"created {case.get('case_id')} status={case.get('status')}")


@cases_app.command("show")
def cases_show(case_id: str):
    from athena.cases.workbench import CaseWorkbench

    case = CaseWorkbench().get(case_id)
    if not case:
        rprint("[red]not found[/red]")
        raise typer.Exit(1)
    rprint(
        {
            "case_id": case.get("case_id"),
            "status": case.get("status"),
            "title": case.get("title"),
            "notes": len(case.get("notes") or []),
            "whatif": len(case.get("whatif_history") or []),
            "feedback": len(case.get("feedback") or []),
            "activity": (case.get("activity") or [])[-5:],
        }
    )


@cases_app.command("status")
def cases_status(
    case_id: str,
    status: str,
    reason: str = typer.Option("", "--reason"),
    analyst: str = "analyst",
):
    from athena.cases.workbench import CaseWorkbench

    case = CaseWorkbench().set_status(case_id, status, analyst=analyst, reason=reason)
    rprint(f"status={case.get('status')}")


@cases_app.command("note")
def cases_note(case_id: str, text: str, analyst: str = "analyst"):
    from athena.cases.workbench import CaseWorkbench

    CaseWorkbench().add_note(case_id, text, analyst=analyst)
    rprint("ok")


@cases_app.command("package")
def cases_package(
    case_id: str,
    output: str = typer.Option("case_package.zip", "--output", "-o"),
    redact: bool = typer.Option(False, "--redact/--no-redact", help="Maschera user/host/IP/path"),
):
    from athena.cases.workbench import CaseWorkbench

    path = CaseWorkbench().export_package(case_id, output, redact=redact)
    rprint(f"package={path} redact={redact}")


@cases_app.command("diff")
def cases_diff(case_a: str, case_b: str):
    from athena.cases.workbench import CaseWorkbench
    from athena.cases.diff import diff_cases

    wb = CaseWorkbench()
    a, b = wb.get(case_a), wb.get(case_b)
    if not a or not b:
        rprint("[red]case missing[/red]")
        raise typer.Exit(1)
    rprint(diff_cases(a, b))


@cases_app.command("weights")
def cases_weights():
    from athena.hypotheses.weights import WeightStore

    rprint(WeightStore().summary())


@cases_app.command("audit")
def cases_audit(
    case_id: str,
    verify: bool = typer.Option(False, "--verify", help="Verifica hash chain"),
    limit: int = typer.Option(50, "--limit", "-n"),
):
    """Mostra audit trail append-only (hash-chained) del case."""
    from athena.cases.workbench import CaseWorkbench

    wb = CaseWorkbench()
    if verify:
        rprint(wb.verify_audit(case_id))
        return
    rows = wb.get_audit(case_id, limit=limit)
    if not rows:
        rprint("[yellow]Nessuna entry audit[/yellow]")
        return
    table = Table(title=f"Audit {case_id} ({len(rows)})")
    for col in ("seq", "ts", "actor", "action", "hash"):
        table.add_column(col)
    for r in rows:
        table.add_row(
            str(r.get("seq")),
            str(r.get("ts") or "")[:19],
            str(r.get("actor") or ""),
            str(r.get("action") or ""),
            str(r.get("entry_hash") or "")[:12],
        )
    rprint(table)


@app.command("eval")
def eval_cmd(
    golden_dir: Optional[str] = typer.Option(None, "--golden-dir", help="Dir golden JSON specs"),
    json_out: Optional[str] = typer.Option(None, "--json", help="Salva report JSON"),
):
    """Esegue evaluation pack DDX sui golden cases."""
    from athena.eval.runner import run_eval_pack

    report = run_eval_pack(golden_dir=golden_dir)
    rprint(
        f"[bold]eval[/bold] total={report['total']} passed={report['passed']} "
        f"failed={report['failed']} pass_rate={report['pass_rate']:.0%}"
    )
    for row in report.get("results") or []:
        mark = "OK" if row.get("ok") else "FAIL"
        rprint(
            f"  [{mark}] {row.get('id')} lead={row.get('leading_kind')} "
            f"conf={row.get('leading_confidence')} checks={row.get('checks')}"
        )
    if json_out:
        Path(json_out).write_text(
            json.dumps(report, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
        rprint(f"saved={json_out}")
    if report.get("failed"):
        raise typer.Exit(code=1)


@app.command("serve")
def serve_cmd(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8080, "--port"),
):
    """Avvia API REST locale (FastAPI /analyze /diagnose /cases /memory /eval)."""
    try:
        import uvicorn
    except ImportError as e:
        rprint("[red]Serve richiede fastapi+uvicorn. pip install fastapi uvicorn[/red]")
        raise typer.Exit(1) from e
    rprint(f"Athena API on http://{host}:{port}  docs=/docs")
    uvicorn.run("athena.api.server:app", host=host, port=port, reload=False)


@app.command("redact-file")
def redact_file_cmd(
    input_json: str = typer.Argument(..., help="JSON case/analysis da redarre"),
    output: str = typer.Option("redacted.json", "--output", "-o"),
    salt: str = typer.Option("athena", "--salt"),
):
    """Applica redaction privacy a un JSON e salva il risultato."""
    from athena.export.redaction import redact_obj

    raw = json.loads(Path(input_json).read_text(encoding="utf-8-sig"))
    red = redact_obj(raw, salt=salt)
    Path(output).write_text(json.dumps(red, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    rprint(f"redacted -> {output}")

