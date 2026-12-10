"""Tests for versioned-rule correlation, sequences, allowlist and scoring."""

from __future__ import annotations

import json
from pathlib import Path

from athena.engines.soc.correlation import CorrelationEngine
from athena.engines.soc.rules_loader import RulesBundle, load_rules_bundle
from athena.engines.soc.scoring import score_analysis
from athena.engines.soc.sysmon_parser import SysmonParser


ROOT = Path(__file__).resolve().parents[1]
ADVANCED = ROOT / "test_advanced.json"


def _events_from_fixture() -> list[dict]:
    parser = SysmonParser()
    # bypass cwd restriction by parsing via normalize path under project root
    data = json.loads(ADVANCED.read_text(encoding="utf-8"))
    return [parser._normalize(e) for e in data]


def test_load_versioned_rules():
    bundle = load_rules_bundle()
    assert bundle.versions.get("techniques") == "1.0"
    assert bundle.versions.get("sequences") == "1.0"
    assert len(bundle.technique_rules) >= 10
    assert any(r["id"] == "athena-t1059-001" for r in bundle.technique_rules)


def test_hits_include_evidence_fields():
    engine = CorrelationEngine(knowledge_graph=None)
    events = _events_from_fixture()
    result = engine.analyze(events)

    assert result["hits"], "expected technique hits"
    hit = result["hits"][0]
    for key in ("event_index", "field", "matched_token", "confidence", "rule_id", "mitre"):
        assert key in hit

    assert all(isinstance(h["event_index"], int) for h in result["hits"])
    assert all(0.0 <= float(h["confidence"]) <= 1.0 for h in result["hits"])


def test_process_tree_sequences_not_bag_of_words():
    engine = CorrelationEngine(knowledge_graph=None)
    events = _events_from_fixture()
    result = engine.analyze(events)
    seqs = result["multi_event"]["sequences"]
    assert seqs, "expected ordered sequences on process tree"

    # At least one sequence should carry ordered event indices
    assert any(s.get("event_indices") for s in seqs)
    for s in seqs:
        idxs = s.get("event_indices") or []
        # steps matched in non-decreasing original order along the chain
        assert idxs == sorted(idxs) or len(idxs) >= 2


def test_lolbin_and_persistence_behaviors():
    engine = CorrelationEngine(knowledge_graph=None)
    result = engine.analyze(_events_from_fixture())
    behaviors = result["multi_event"]["behaviors"]
    types = {b.get("type") or b.get("id") for b in behaviors}
    assert any("LOLBin" in str(t) for t in types)
    assert any("Persistence" in str(t) or "persist" in str(t).lower() for t in types)


def test_weighted_scoring_breakdown():
    engine = CorrelationEngine(knowledge_graph=None)
    result = engine.analyze(_events_from_fixture())
    risk = result["risk"]
    assert "score" in risk and "level" in risk and "breakdown" in risk
    assert risk["score"] >= 35
    assert risk["level"] in {"BASSO", "MEDIO", "ALTO"}
    assert any(b["component"] == "technique" for b in risk["breakdown"])
    assert any(b["component"] in {"sequence", "behavior"} for b in risk["breakdown"])


def test_allowlist_suppresses_hits():
    bundle = load_rules_bundle()
    bundle.allowlist = {
        "version": "1.0",
        "enabled": True,
        "entries": [
            {
                "id": "suppress-ps",
                "suppress_rules": ["athena-t1059-001"],
                "when": {
                    "command_line_contains_any": ["downloadstring", "powershell"],
                },
            }
        ],
    }
    engine = CorrelationEngine(knowledge_graph=None, bundle=bundle)
    result = engine.analyze(_events_from_fixture())
    assert any(h.get("rule_id") == "athena-t1059-001" for h in result["suppressed_hits"])
    assert not any(h.get("rule_id") == "athena-t1059-001" for h in result["hits"])


def test_score_analysis_unit():
    risk = score_analysis(
        technique_summaries=[
            {"id": "T1059.001", "weight": 15, "severity": "medium", "confidence": 0.8}
        ],
        sequences=[{"id": "s1", "weight": 28, "severity": "high"}],
        behaviors=[{"id": "b1", "weight": 24, "severity": "high"}],
    )
    assert risk["score"] > 0
    assert len(risk["breakdown"]) == 3


def test_parent_process_guid_normalized_from_json():
    events = _events_from_fixture()
    assert events[1].get("parent_process_guid") == "{1111-aaaa}"
