from datetime import datetime
from pathlib import Path

class ReportGenerator:
    def generate_markdown(self, analysis_result: dict, output_path: str = None) -> str:
        events = analysis_result.get("events_parsed", 0)
        suggestions = analysis_result.get("mitre_suggestions", [])
        multi = analysis_result.get("multi_event", {})
        expl = analysis_result.get("explainability", {})
        risk = expl.get("risk_level", "N/A")

        lines = [
            "# Athena Analysis Report",
            f"*Data:* {datetime.now().strftime('%Y-%m-%d %H:%M')}",
            f"*File analizzato:* {analysis_result.get('file', 'N/A')}",
            "",
            "## Riepilogo",
            f"- Eventi analizzati: *{events}*",
            f"- Technique MITRE rilevate: *{len(suggestions)}*",
            f"- Rischio: *{risk}*",
            "",
            "## Technique MITRE",
        ]

        if suggestions:
            for t in suggestions:
                lines.append(f"- *{t['id']}* — {t['name']}")
        else:
            lines.append("- Nessuna technique rilevata")

        lines.append("")
        lines.append("## Analisi Multi-Evento")

        sequences = multi.get("sequences", [])
        behaviors = multi.get("behaviors", [])

        if sequences:
            lines.append("### Sequenze")
            for s in sequences:
                lines.append(f"- *{s.get('type')}* ({s.get('severity', '')}): {s.get('description', '')}")

        if behaviors:
            lines.append("### Comportamenti")
            for b in behaviors:
                lines.append(f"- *{b.get('type')}* ({b.get('severity', '')}): {b.get('details', '')}")

        if not sequences and not behaviors:
            lines.append("- Nessuna sequenza o comportamento avanzato rilevato")

        lines.append("")
        lines.append("## Spiegazione")
        lines.append(expl.get("raw", "Non disponibile"))

        report = "\n".join(lines)

        if output_path:
            Path(output_path).write_text(report, encoding="utf-8")

        return report