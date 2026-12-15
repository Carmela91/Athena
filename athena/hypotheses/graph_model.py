"""Evidence-based Differential Diagnosis Graph."""

from __future__ import annotations

from typing import Any

from athena.hypotheses.schema import (
    DiagnosisGraph,
    DiagnosisReport,
    GraphEdge,
    GraphNode,
    Hypothesis,
)


def _hyp_kind(h: Hypothesis | dict) -> str:
    if isinstance(h, Hypothesis):
        k = h.kind
        return k.value if hasattr(k, "value") else str(k)
    return str(h.get("kind") or "")


def _hyp_field(h: Hypothesis | dict, name: str, default=None):
    if isinstance(h, Hypothesis):
        return getattr(h, name, default)
    return h.get(name, default)


def _add_claims_for_hyp(h, hid, max_claims_per_hyp, add_node, add_edge) -> None:
    claims = _hyp_field(h, "claims") or []

    def claim_sort_key(c):
        if isinstance(c, dict):
            pol = c.get("polarity")
            wgt = float(c.get("weight") or 0)
        else:
            pol = c.polarity.value if hasattr(c.polarity, "value") else c.polarity
            wgt = float(c.weight)
        return (0 if pol == "support" else 1, -wgt)

    ordered = sorted(claims, key=claim_sort_key)[:max_claims_per_hyp]
    for c in ordered:
        if isinstance(c, dict):
            cid = str(c.get("claim_id"))
            pol = str(c.get("polarity") or "support")
            stmt = str(c.get("statement") or "")
            wgt = float(c.get("weight") or 1)
            ev_idx = list(c.get("event_indices") or [])
            erefs = list(c.get("evidence_refs") or [])
            mitre = list(c.get("mitre_ids") or [])
        else:
            cid = str(c.claim_id)
            pol = c.polarity.value if hasattr(c.polarity, "value") else str(c.polarity)
            stmt = c.statement
            wgt = float(c.weight)
            ev_idx = list(c.event_indices or [])
            erefs = list(c.evidence_refs or [])
            mitre = list(c.mitre_ids or [])

        ell = "..." if len(stmt) > 90 else ""
        add_node(
            GraphNode(
                id=cid,
                kind="claim",
                label=stmt[:90] + ell,
                polarity=pol,
                weight=wgt,
                meta={"mitre_ids": mitre, "event_indices": ev_idx, "hypothesis_id": hid},
            )
        )
        rel = "supports" if pol == "support" else "contradicts"
        sign = "+" if pol == "support" else "-"
        add_edge(
            GraphEdge(
                source=cid,
                target=hid,
                rel=rel,
                weight=wgt,
                label=f"{sign}{wgt:.1f}",
            )
        )
        for idx in ev_idx[:6]:
            eid = f"event:{idx}"
            add_node(
                GraphNode(
                    id=eid,
                    kind="event",
                    label=f"event#{idx}",
                    meta={"event_index": idx},
                )
            )
            add_edge(GraphEdge(source=cid, target=eid, rel="grounded_in", weight=1.0))
        for ref in erefs[:4]:
            rid = f"evref:{ref}"
            add_node(
                GraphNode(
                    id=rid,
                    kind="evidence",
                    label=str(ref)[:40],
                    meta={"evidence_id": ref},
                )
            )
            add_edge(GraphEdge(source=cid, target=rid, rel="grounded_in", weight=0.8))


def _add_missing_nodes(missing, leading_id, seen_nodes, add_node, add_edge) -> None:
    for m in missing or []:
        if isinstance(m, dict):
            mid = str(m.get("item_id") or str(m.get("description", "miss"))[:24])
            desc = str(m.get("description") or "")
            pri = str(m.get("priority") or "medium")
            rel_hyps = list(m.get("related_hypothesis_ids") or [])
            action = str(m.get("suggested_action") or "")
        else:
            mid = str(getattr(m, "item_id", "miss"))
            desc = str(getattr(m, "description", ""))
            pri = str(getattr(m, "priority", "medium"))
            rel_hyps = list(getattr(m, "related_hypothesis_ids", []) or [])
            action = str(getattr(m, "suggested_action", "") or "")

        nid = f"miss:{mid}"
        ell = "..." if len(desc) > 80 else ""
        add_node(
            GraphNode(
                id=nid,
                kind="missing",
                label=desc[:80] + ell,
                meta={"priority": pri, "suggested_action": action},
            )
        )
        targets = rel_hyps or ([leading_id] if leading_id else [])
        for hid in targets:
            if hid and hid in seen_nodes:
                add_edge(
                    GraphEdge(
                        source=nid,
                        target=str(hid),
                        rel="gap_for",
                        weight=1.5 if pri == "high" else 1.0,
                        label=pri,
                    )
                )


def build_diagnosis_graph(
    hypotheses: list[Hypothesis] | list[dict[str, Any]] | DiagnosisReport,
    missing: list[Any] | None = None,
    leading_id: str | None = None,
    max_claims_per_hyp: int = 8,
) -> DiagnosisGraph:
    if isinstance(hypotheses, DiagnosisReport):
        leading_id = leading_id or hypotheses.leading_hypothesis_id
        missing = missing if missing is not None else hypotheses.missing_evidence
        hypotheses = hypotheses.hypotheses

    nodes: list[GraphNode] = []
    edges: list[GraphEdge] = []
    seen_nodes: set[str] = set()
    seen_edges: set[tuple[str, str, str]] = set()

    def add_node(n: GraphNode) -> None:
        if n.id in seen_nodes:
            return
        seen_nodes.add(n.id)
        nodes.append(n)

    def add_edge(e: GraphEdge) -> None:
        key = (e.source, e.rel, e.target)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append(e)

    if not leading_id and hypotheses:
        leading_id = _hyp_field(hypotheses[0], "hypothesis_id")

    for h in hypotheses:
        hid = str(_hyp_field(h, "hypothesis_id"))
        title = str(_hyp_field(h, "title") or hid)
        conf = float(_hyp_field(h, "confidence") or 0)
        rank = _hyp_field(h, "rank") or 0
        add_node(
            GraphNode(
                id=hid,
                kind="hypothesis",
                label=f"#{rank} {title}",
                confidence=conf,
                meta={
                    "kind": _hyp_kind(h),
                    "support": _hyp_field(h, "support_score"),
                    "contradict": _hyp_field(h, "contradict_score"),
                    "is_leading": hid == leading_id,
                    "mitre_ids": _hyp_field(h, "mitre_ids") or [],
                    "attack_phases": _hyp_field(h, "attack_phases") or [],
                },
            )
        )
        _add_claims_for_hyp(h, hid, max_claims_per_hyp, add_node, add_edge)

    _add_missing_nodes(missing, leading_id, seen_nodes, add_node, add_edge)

    return DiagnosisGraph(
        nodes=nodes,
        edges=edges,
        leading_hypothesis_id=leading_id,
        stats={
            "node_count": len(nodes),
            "edge_count": len(edges),
            "hypotheses": sum(1 for n in nodes if n.kind == "hypothesis"),
            "claims": sum(1 for n in nodes if n.kind == "claim"),
            "events": sum(1 for n in nodes if n.kind == "event"),
            "missing": sum(1 for n in nodes if n.kind == "missing"),
        },
    )


def graph_to_mermaid(graph: DiagnosisGraph | dict[str, Any], max_edges: int = 40) -> str:
    if isinstance(graph, dict):
        nodes = graph.get("nodes") or []
        edges = graph.get("edges") or []
        leading = graph.get("leading_hypothesis_id")
    else:
        nodes = [n.model_dump(mode="json") for n in graph.nodes]
        edges = [e.model_dump(mode="json") for e in graph.edges]
        leading = graph.leading_hypothesis_id

    def safe_id(i: str) -> str:
        return "n_" + "".join(ch if ch.isalnum() else "_" for ch in i)[:48]

    def safe_label(s: str) -> str:
        return (s or "").replace('"', "'").replace("\n", " ")[:60]

    lines = ["flowchart LR"]
    for n in nodes:
        nid = safe_id(str(n.get("id")))
        kind = n.get("kind")
        label = safe_label(str(n.get("label") or n.get("id")))
        if kind == "hypothesis":
            conf = n.get("confidence")
            star = " *" if n.get("id") == leading else ""
            conf_s = f" conf={float(conf):.2f}" if conf is not None else ""
            lines.append(f'  {nid}["{label}{conf_s}{star}"]')
        elif kind == "claim":
            if n.get("polarity") == "support":
                lines.append(f'  {nid}(["{label}"])')
            else:
                lines.append(f'  {nid}[["{label}"]]')
        elif kind == "missing":
            lines.append(f'  {nid}("{label}")')
        elif kind == "event":
            lines.append(f"  {nid}(({label}))")
        else:
            lines.append(f"  {nid}({label})")

    shown = 0
    for e in edges:
        if e.get("rel") == "grounded_in":
            continue
        if shown >= max_edges:
            break
        s = safe_id(str(e.get("source")))
        t = safe_id(str(e.get("target")))
        lab = safe_label(str(e.get("label") or e.get("rel") or ""))
        lines.append(f"  {s} -->|{lab}| {t}")
        shown += 1
    return "\n".join(lines)


def graph_to_ascii(graph: DiagnosisGraph | dict[str, Any]) -> str:
    if isinstance(graph, dict):
        nodes = {n["id"]: n for n in (graph.get("nodes") or [])}
        edges = graph.get("edges") or []
        leading = graph.get("leading_hypothesis_id")
    else:
        nodes = {n.id: n.model_dump(mode="json") for n in graph.nodes}
        edges = [e.model_dump(mode="json") for e in graph.edges]
        leading = graph.leading_hypothesis_id

    hyps = [n for n in nodes.values() if n.get("kind") == "hypothesis"]
    hyps.sort(key=lambda n: (-(n.get("confidence") or 0), n.get("label") or ""))
    lines: list[str] = []
    for h in hyps:
        mark = ">" if h.get("id") == leading else " "
        lines.append(f"{mark} [{float(h.get('confidence') or 0):.2f}] {h.get('label')}")
        incoming = [
            e
            for e in edges
            if e.get("target") == h.get("id") and e.get("rel") in {"supports", "contradicts"}
        ]
        for e in incoming:
            c = nodes.get(e.get("source"), {})
            sign = "+" if e.get("rel") == "supports" else "-"
            lines.append(f"    {sign}{float(e.get('weight') or 0):.1f} {c.get('label')}")
        gaps = [e for e in edges if e.get("target") == h.get("id") and e.get("rel") == "gap_for"]
        for e in gaps:
            m = nodes.get(e.get("source"), {})
            lines.append(f"    ? missing: {m.get('label')}")
    return "\n".join(lines)
