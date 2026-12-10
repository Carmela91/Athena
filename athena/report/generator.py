from datetime import datetime
from pathlib import Path
from typing import Any

from athena.models.contracts import AnalysisResult


class ReportGenerator:
    def generate_markdown(self, analysis_result: dict | AnalysisResult, output_path: str = None) -> str:
        if isinstance(analysis_result, AnalysisResult):
            data = analysis_result.to_legacy_dict()
            result_obj = analysis_result
        else:
            data = analysis_result
            result_obj = None

        events = data.get("events_parsed", 0)
        suggestions = data.get("mitre_suggestions", [])
        multi = data.get("multi_event", {})
        expl = data.get("explainability", {})
        risk_obj = data.get("risk") or {}
        risk = risk_obj.get("level") or expl.get("risk_level", "N/A")
        risk_score = risk_obj.get("score", expl.get("risk_score", "N/A"))
        hits = data.get("hits") or []
        findings = data.get("findings") or []
        evidence = data.get("evidence") or []
        forensic = data.get("forensic") or {}
        graph = data.get("graph") or {}
        iocs = data.get("iocs") or []
        narrative = (expl.get("narrative") or {}) if isinstance(expl, dict) else {}

        lines = [
            "# Athena DFIR Analysis Report",
            f"*Data:* {datetime.now().strftime('%Y-%m-%d %H:%M')}",
            f"*File/case:* {data.get('file') or data.get('source_file', 'N/A')}",
            f"*Request:* {data.get('request_id', 'N/A')}",
            "",
            "## Executive summary",
            data.get("summary") or expl.get("raw") or "N/A",
            "",
            "## Riepilogo",
            f"- Eventi analizzati: *{events}*",
            f"- Technique MITRE: *{len(suggestions)}*",
            f"- Findings: *{len(findings)}*",
            f"- Evidence refs: *{len(evidence)}*",
            f"- IOC estratti: *{len(iocs)}*",
            f"- Rischio: *{risk}* (score {risk_score})",
            f"- KG nodes/edges: *{graph.get('node_count', 'n/a')}* / *{graph.get('edge_count', 'n/a')}*",
            "",
            "## Technique MITRE",
        ]

        if suggestions:
            for t in suggestions:
                conf = t.get("confidence")
                conf_s = f" conf={conf:.2f}" if isinstance(conf, (int, float)) else ""
                lines.append(
                    f"- *{t.get('id')}* — {t.get('name', '')} "
                    f"(severity={t.get('severity', 'n/a')}, hits={t.get('hit_count', 0)}{conf_s})"
                )
                for ev in (t.get("evidence") or [])[:5]:
                    lines.append(
                        f"  - evidence `{ev.get('evidence_id', ev.get('rule_id', ''))}` "
                        f"event#{ev.get('event_index')} field=`{ev.get('field')}` "
                        f"token=`{ev.get('matched_token')}`"
                    )
        else:
            lines.append("- Nessuna technique rilevata")

        lines += ["", "## Findings (ancorati a evidence)"]
        if findings:
            for f in findings:
                kind = f.get("kind") if isinstance(f, dict) else getattr(f, "kind", "")
                title = f.get("title") if isinstance(f, dict) else getattr(f, "title", "")
                sev = f.get("severity") if isinstance(f, dict) else getattr(f, "severity", "")
                conf = f.get("confidence") if isinstance(f, dict) else getattr(f, "confidence", 0)
                refs = f.get("evidence_refs") if isinstance(f, dict) else getattr(f, "evidence_refs", [])
                lines.append(f"- **[{kind}]** {title} (sev={sev}, conf={conf})")
                if refs:
                    lines.append(f"  - evidence_refs: {', '.join(refs[:8])}")
        else:
            lines.append("- Nessun finding")

        lines += ["", "## IOC"]
        if iocs:
            for i in iocs[:40]:
                lines.append(
                    f"- `{i.get('type')}` `{i.get('value')}` (event#{i.get('event_index')}, conf={i.get('confidence')})"
                )
        else:
            lines.append("- Nessun IOC estratto")

        lines += ["", "## Timeline forense"]
        for ev in (forensic.get("timeline") or [])[:40]:
            lines.append(
                f"- #{ev.get('order')} event#{ev.get('event_index')} "
                f"{ev.get('timestamp') or ''} | {ev.get('image') or ''} | {(ev.get('command_line') or '')[:120]}"
            )

        lines += ["", "## Attack chain"]
        chain = forensic.get("attack_chain") or []
        lines.append(" → ".join(chain) if chain else "- n/d")

        lines += ["", "## Analisi Multi-Evento"]
        sequences = multi.get("sequences", [])
        behaviors = multi.get("behaviors", [])
        if sequences:
            lines.append("### Sequenze")
            for s in sequences:
                lines.append(
                    f"- *{s.get('type')}* ({s.get('severity', '')}): {s.get('description', '')}"
                )
                lines.append(f"  - eventi: {s.get('event_indices')}")
        if behaviors:
            lines.append("### Comportamenti")
            for b in behaviors:
                lines.append(
                    f"- *{b.get('type')}* ({b.get('severity', '')}): {b.get('details', '')}"
                )
        if not sequences and not behaviors:
            lines.append("- Nessuna sequenza/behavior")

        if graph.get("paths"):
            lines += ["", "## Knowledge Graph paths"]
            for p in graph.get("paths")[:15]:
                lines.append("- " + " → ".join(p))

        if narrative:
            lines += ["", "## Narrative LLM (validata, non autoritativa sul risk)"]
            lines.append(narrative.get("summary") or "")
            lines.append("")
            lines.append(f"Risk commentary: {narrative.get('risk_commentary') or ''}")
            if narrative.get("investigator_actions"):
                lines.append("### Azioni investigator")
                for a in narrative["investigator_actions"]:
                    lines.append(f"- {a}")
            if narrative.get("forensic_notes"):
                lines.append("### Note forensi")
                for n in narrative["forensic_notes"]:
                    lines.append(f"- {n}")

        breakdown = risk_obj.get("breakdown") or expl.get("risk_breakdown") or []
        if breakdown:
            lines += ["", "## Risk breakdown"]
            for item in breakdown:
                lines.append(
                    f"- {item.get('component')} `{item.get('id')}`: {item.get('contribution')}"
                )

        lines += ["", "## Evidence catalog"]
        for e in evidence[:40]:
            lines.append(
                f"- `{e.get('evidence_id')}` kind={e.get('kind')} event#{e.get('event_index')} "
                f"field={e.get('field')} token={e.get('matched_token')} "
                f"snippet={(e.get('snippet') or '')[:100]}"
            )

        report = "\n".join(lines)
        if output_path:
            Path(output_path).write_text(report, encoding="utf-8")
        return report
