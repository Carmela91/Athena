"""Evidence-rich correlation engine driven by versioned YAML/JSON rules."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from athena.engines.soc.rules_loader import RulesBundle, load_rules_bundle
from athena.engines.soc.scoring import score_analysis
from athena.engines.soc.detectors.sqli import SqliDetector
from athena.engines.soc.detectors.assembly_malware import AssemblyMalwareDetector
from athena.engines.soc.detectors.yara_scan import YaraDetector
from athena.engines.soc.detectors.hash_ioc import HashIocMatcher
from athena.engines.soc.detectors.pe_triage import PeTriageDetector
from athena.engines.soc.detectors.ai_agent_abuse import AiAgentAbuseDetector


class CorrelationEngine:
    def __init__(
        self,
        knowledge_graph=None,
        rules_dir: str | None = None,
        allowlist_path: str | None = None,
        bundle: RulesBundle | None = None,
    ):
        self.kg = knowledge_graph
        self.bundle = bundle or load_rules_bundle(rules_dir, allowlist_path)
        self.rules = self.bundle.technique_rules
        self._rules_by_id = self.bundle.rules_by_id

    def analyze(
        self,
        events: list[dict],
        *,
        enable_special: bool = True,
        enable_yara: bool = True,
        enable_hash_ioc: bool = True,
    ) -> dict[str, Any]:
        """Correlate events. Detector modules can be toggled from the Control Panel."""
        clean = [e for e in events if isinstance(e, dict) and "error" not in e]
        indexed = self._index_events(clean)

        hits, suppressed = self._match_technique_hits(indexed)
        techniques = self._summarize_techniques(hits)
        multi = self._correlate_multi(indexed, hits)

        special_hits: list[dict[str, Any]] = []
        if enable_special:
            try:
                special_hits.extend(SqliDetector().scan_events(indexed))
            except Exception:
                pass
            try:
                special_hits.extend(AssemblyMalwareDetector().scan_events(indexed))
            except Exception:
                pass
            try:
                special_hits.extend(PeTriageDetector().scan_events(indexed))
            except Exception:
                pass
            try:
                special_hits.extend(AiAgentAbuseDetector().scan_events(indexed))
            except Exception:
                pass

        yara_info: dict[str, Any] = {"status": "skipped"}
        if enable_yara:
            try:
                yara_det = YaraDetector()
                yara_info = yara_det.info()
                special_hits.extend(yara_det.scan_events(indexed))
            except Exception as e:
                yara_info = {"status": f"error:{e}"}
        else:
            yara_info = {"status": "disabled_by_control"}

        if enable_hash_ioc:
            try:
                special_hits.extend(HashIocMatcher(self.kg).scan_events(indexed))
            except Exception:
                pass

        techniques = self._merge_special_into_techniques(techniques, special_hits)

        risk = score_analysis(
            technique_summaries=techniques,
            sequences=multi.get("sequences", []),
            behaviors=multi.get("behaviors", []),
            suppressed_hits=len(suppressed),
            special_hits=special_hits,
        )
        return {
            "hits": hits,
            "suppressed_hits": suppressed,
            "special_hits": special_hits,
            "mitre_suggestions": techniques,
            "multi_event": multi,
            "risk": risk,
            "rules_meta": {
                "versions": {
                    **(self.bundle.versions or {}),
                    "sqli_detector": SqliDetector.version,
                    "assembly_malware_detector": AssemblyMalwareDetector.version,
                    "pe_triage_detector": PeTriageDetector.version,
                    "ai_agent_abuse_detector": AiAgentAbuseDetector.version,
                    "yara_detector": YaraDetector.version,
                    "hash_ioc_matcher": HashIocMatcher.version,
                    "yara_status": yara_info,
                },
                "sources": self.bundle.sources,
                "rules_loaded": len(self.rules),
                "special_hits": len(special_hits),
                "controls": {
                    "enable_special": enable_special,
                    "enable_yara": enable_yara,
                    "enable_hash_ioc": enable_hash_ioc,
                },
            },
        }

    def correlate(self, events: list[dict]) -> list[dict]:
        return self.analyze(events)["mitre_suggestions"]

    def correlate_multi(self, events: list[dict]) -> dict:
        return self.analyze(events)["multi_event"]

    def _index_events(self, events: list[dict]) -> list[dict]:
        prepared: list[dict] = []
        for idx, ev in enumerate(events):
            item = dict(ev)
            item["_index"] = idx
            item["_ts"] = self._parse_ts(ev)
            if not item.get("parent_process_guid"):
                item["parent_process_guid"] = ev.get("ParentProcessGuid")
            prepared.append(item)
        prepared.sort(
            key=lambda e: (e["_ts"] is None, e["_ts"] or datetime.min, e["_index"])
        )
        for order, item in enumerate(prepared):
            item["_order"] = order
        return prepared

    @staticmethod
    def _parse_ts(event: dict) -> datetime | None:
        for key in ("utc_time", "UtcTime", "timestamp", "time", "TimeCreated"):
            raw = event.get(key)
            if not raw:
                continue
            if isinstance(raw, (int, float)):
                try:
                    return datetime.utcfromtimestamp(raw)
                except (OverflowError, OSError, ValueError):
                    continue
            text = str(raw).strip().replace("Z", "+00:00")
            for candidate in (text, text.replace(" ", "T", 1)):
                try:
                    return datetime.fromisoformat(candidate)
                except ValueError:
                    continue
            for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
                try:
                    return datetime.strptime(str(raw)[:26], fmt)
                except ValueError:
                    continue
        return None

    def _match_technique_hits(
        self, events: list[dict]
    ) -> tuple[list[dict], list[dict]]:
        hits: list[dict] = []
        suppressed: list[dict] = []
        for ev in events:
            for rule in self.rules:
                match = self._match_rule_on_event(rule, ev)
                if not match:
                    continue
                hit = {
                    "rule_id": rule.get("id"),
                    "mitre": rule.get("mitre"),
                    "title": rule.get("title"),
                    "severity": rule.get("severity", "medium"),
                    "weight": rule.get("weight", 12),
                    "event_index": ev.get("_index"),
                    "field": match["field"],
                    "matched_token": match["matched_token"],
                    "confidence": float(rule.get("confidence", 0.5)),
                    "image": ev.get("image"),
                    "command_line": ev.get("command_line"),
                    "process_guid": ev.get("process_guid"),
                    "parent_process_guid": ev.get("parent_process_guid"),
                    "user": ev.get("user"),
                }
                if self._is_allowlisted(hit, ev):
                    hit["suppressed"] = True
                    suppressed.append(hit)
                else:
                    hits.append(hit)
        return hits, suppressed

    def _match_rule_on_event(self, rule: dict, event: dict) -> dict | None:
        fields = rule.get("fields") or ["command_line", "image"]
        match = rule.get("match") or {}
        match_type = (match.get("type") or "contains").lower()
        tokens = match.get("tokens") or rule.get("keywords") or []
        if not tokens:
            return None
        for field in fields:
            value = event.get(field)
            if value is None:
                continue
            text = str(value)
            text_l = text.lower()
            for token in tokens:
                token_s = str(token)
                if match_type == "regex":
                    try:
                        if re.search(token_s, text, flags=re.IGNORECASE):
                            return {"field": field, "matched_token": token_s}
                    except re.error:
                        continue
                else:
                    if token_s.lower() in text_l:
                        return {"field": field, "matched_token": token_s}
        return None

    def _is_allowlisted(self, hit: dict, event: dict) -> bool:
        al = self.bundle.allowlist or {}
        if not al.get("enabled"):
            return False
        for entry in al.get("entries") or []:
            if not self._allow_when_matches(entry.get("when") or {}, event):
                continue
            rules = set(entry.get("suppress_rules") or [])
            mitres = {m.upper() for m in (entry.get("suppress_mitre") or [])}
            if rules and hit.get("rule_id") in rules:
                return True
            if mitres and str(hit.get("mitre", "")).upper() in mitres:
                return True
            if not rules and not mitres:
                return True
        return False

    @staticmethod
    def _allow_when_matches(when: dict, event: dict) -> bool:
        if not when:
            return True
        user = (event.get("user") or "").lower()
        image = event.get("image") or ""
        image_l = image.lower()
        cmd = event.get("command_line") or ""
        cmd_l = cmd.lower()

        user_in = when.get("user_in") or []
        if user_in and user not in {u.lower() for u in user_in}:
            return False

        for suffix in when.get("image_endswith") or []:
            if not image_l.endswith(str(suffix).lower()):
                return False

        for frag in when.get("image_contains") or []:
            if str(frag).lower() not in image_l:
                return False

        for frag in when.get("command_line_contains_all") or []:
            if str(frag).lower() not in cmd_l:
                return False

        any_frags = when.get("command_line_contains_any") or []
        if any_frags and not any(str(f).lower() in cmd_l for f in any_frags):
            return False
        return True

    def _summarize_techniques(self, hits: list[dict]) -> list[dict]:
        by_mitre: dict[str, dict] = {}
        for hit in hits:
            mitre = hit.get("mitre")
            if not mitre:
                continue
            key = str(mitre).upper()
            bucket = by_mitre.get(key)
            if bucket is None:
                tech_meta = {}
                if self.kg is not None:
                    tech_meta = self.kg.get_technique(key) or {}
                bucket = {
                    "id": key,
                    "name": tech_meta.get("name") or hit.get("title") or key,
                    "description": tech_meta.get("description", ""),
                    "severity": hit.get("severity", "medium"),
                    "weight": hit.get("weight", 12),
                    "confidence": hit.get("confidence", 0.5),
                    "hit_count": 0,
                    "evidence": [],
                }
                by_mitre[key] = bucket
            bucket["hit_count"] += 1
            bucket["confidence"] = max(
                float(bucket["confidence"]), float(hit["confidence"])
            )
            if self._severity_rank(hit.get("severity")) > self._severity_rank(
                bucket.get("severity")
            ):
                bucket["severity"] = hit.get("severity")
            bucket["weight"] = max(
                float(bucket.get("weight") or 0), float(hit.get("weight") or 0)
            )
            if len(bucket["evidence"]) < 8:
                bucket["evidence"].append(
                    {
                        "event_index": hit["event_index"],
                        "field": hit["field"],
                        "matched_token": hit["matched_token"],
                        "confidence": hit["confidence"],
                        "rule_id": hit["rule_id"],
                    }
                )
        return sorted(
            by_mitre.values(),
            key=lambda t: (
                float(t.get("confidence", 0)) * float(t.get("weight", 0)),
                t["id"],
            ),
            reverse=True,
        )

    @staticmethod
    def _severity_rank(severity: str | None) -> int:
        order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        return order.get((severity or "medium").lower(), 2)

    def _correlate_multi(self, events: list[dict], hits: list[dict]) -> dict:
        parent_child = self._build_parent_child(events)
        tree_index = self._build_tree_index(events)
        hits_by_event = self._hits_by_event(hits)
        sequences = self._detect_sequences(events, hits_by_event, tree_index)
        behaviors = self._detect_behaviors(events, hits, hits_by_event, tree_index)
        return {
            "parent_child": parent_child[:20],
            "sequences": sequences,
            "behaviors": behaviors,
            "process_tree_roots": list(tree_index.get("roots", []))[:10],
        }

    def _build_parent_child(self, events: list[dict]) -> list[dict]:
        by_guid = {
            ev.get("process_guid"): ev for ev in events if ev.get("process_guid")
        }
        relations = []
        for ev in events:
            parent_guid = ev.get("parent_process_guid")
            if not parent_guid or parent_guid not in by_guid:
                continue
            parent = by_guid[parent_guid]
            relations.append(
                {
                    "parent": parent.get("image"),
                    "parent_index": parent.get("_index"),
                    "child": ev.get("image"),
                    "child_index": ev.get("_index"),
                    "child_cmd": ev.get("command_line"),
                    "parent_guid": parent_guid,
                    "child_guid": ev.get("process_guid"),
                }
            )
        return relations

    def _build_tree_index(self, events: list[dict]) -> dict[str, Any]:
        by_guid: dict[str, dict] = {}
        children: dict[str, list[str]] = {}
        for ev in events:
            guid = ev.get("process_guid")
            if not guid:
                continue
            by_guid[guid] = ev
            parent = ev.get("parent_process_guid")
            if parent:
                children.setdefault(parent, []).append(guid)

        roots = [
            g
            for g, ev in by_guid.items()
            if not ev.get("parent_process_guid")
            or ev.get("parent_process_guid") not in by_guid
        ]

        def path_for(guid: str) -> list[dict]:
            chain: list[dict] = []
            seen = set()
            cur = guid
            while cur and cur in by_guid and cur not in seen:
                seen.add(cur)
                chain.append(by_guid[cur])
                cur = by_guid[cur].get("parent_process_guid")
            chain.reverse()
            return chain

        paths = {g: path_for(g) for g in by_guid}
        return {
            "by_guid": by_guid,
            "children": children,
            "roots": roots,
            "paths": paths,
        }

    @staticmethod
    def _hits_by_event(hits: list[dict]) -> dict[int, list[dict]]:
        out: dict[int, list[dict]] = {}
        for h in hits:
            out.setdefault(h["event_index"], []).append(h)
        return out

    def _detect_sequences(
        self,
        events: list[dict],
        hits_by_event: dict[int, list[dict]],
        tree_index: dict[str, Any],
    ) -> list[dict]:
        found: list[dict] = []
        for seq in self.bundle.sequences:
            match = self._match_sequence(seq, events, hits_by_event, tree_index)
            if match:
                found.append(match)
        return found

    def _match_sequence(
        self,
        seq: dict,
        events: list[dict],
        hits_by_event: dict[int, list[dict]],
        tree_index: dict[str, Any],
    ) -> dict | None:
        steps = seq.get("steps") or []
        if not steps:
            return None

        require_tree = bool(seq.get("require_process_tree"))
        window = int(seq.get("window_events") or max(10, len(events)))

        candidates: list[list[dict]] = []
        if require_tree or tree_index.get("paths"):
            seen_path_keys = set()
            for path in tree_index.get("paths", {}).values():
                key = tuple(e.get("_index") for e in path)
                if key in seen_path_keys or len(path) < 1:
                    continue
                seen_path_keys.add(key)
                candidates.append(path)
        if not require_tree:
            candidates.append(
                sorted(events, key=lambda e: e.get("_order", e.get("_index", 0)))
            )

        for chain in candidates:
            for start in range(0, max(1, len(chain))):
                window_events = chain[start : start + window]
                step_hits = self._match_steps_in_order(
                    steps, window_events, hits_by_event
                )
                if step_hits is None:
                    continue
                return {
                    "id": seq.get("id"),
                    "type": seq.get("title") or seq.get("id"),
                    "severity": (seq.get("severity") or "high").upper(),
                    "weight": seq.get("weight", 20),
                    "description": self._sequence_description(seq, step_hits),
                    "mitre": seq.get("mitre") or [],
                    "require_process_tree": require_tree,
                    "event_indices": [s["event_index"] for s in step_hits],
                    "steps_matched": step_hits,
                }
        return None

    def _match_steps_in_order(
        self,
        steps: list[dict],
        window_events: list[dict],
        hits_by_event: dict[int, list[dict]],
    ) -> list[dict] | None:
        matched_steps: list[dict] = []
        cursor = 0
        for step_idx, step in enumerate(steps):
            found = None
            for pos in range(cursor, len(window_events)):
                ev = window_events[pos]
                ok, detail = self._event_matches_step(ev, step, hits_by_event)
                if ok:
                    found = {
                        "step_index": step_idx,
                        "event_index": ev.get("_index"),
                        "order": ev.get("_order"),
                        "detail": detail,
                        "image": ev.get("image"),
                    }
                    cursor = pos + 1
                    break
            if found is None:
                return None
            matched_steps.append(found)
        return matched_steps

    def _event_matches_step(
        self,
        event: dict,
        step: dict,
        hits_by_event: dict[int, list[dict]],
    ) -> tuple[bool, dict]:
        idx = event.get("_index")
        event_hits = hits_by_event.get(idx, [])
        rule_ids = {h.get("rule_id") for h in event_hits}
        any_rules = set(step.get("any_rules") or [])
        if any_rules and rule_ids & any_rules:
            hit = next(h for h in event_hits if h.get("rule_id") in any_rules)
            return True, {
                "via": "rule",
                "rule_id": hit.get("rule_id"),
                "field": hit.get("field"),
                "matched_token": hit.get("matched_token"),
            }

        tokens = [str(t).lower() for t in (step.get("any_tokens") or [])]
        if tokens:
            blob_fields = {
                "command_line": (event.get("command_line") or "").lower(),
                "image": (event.get("image") or "").lower(),
            }
            for field, text in blob_fields.items():
                for tok in tokens:
                    if tok in text:
                        return True, {
                            "via": "token",
                            "field": field,
                            "matched_token": tok,
                        }
        return False, {}

    @staticmethod
    def _sequence_description(seq: dict, step_hits: list[dict]) -> str:
        base = seq.get("description") or seq.get("title") or "Sequenza sospetta"
        indices = ", ".join(str(s["event_index"]) for s in step_hits)
        return f"{base} (eventi: {indices})"

    def _detect_behaviors(
        self,
        events: list[dict],
        hits: list[dict],
        hits_by_event: dict[int, list[dict]],
        tree_index: dict[str, Any],
    ) -> list[dict]:
        found: list[dict] = []
        for beh in self.bundle.behaviors:
            bid = beh.get("id") or ""
            if bid == "beh-lolbins-chain" or beh.get("lolbins"):
                hit = self._detect_lolbin_chain(beh, events, tree_index)
                if hit:
                    found.append(hit)
            else:
                hit = self._detect_generic_behavior(beh, events, hits)
                if hit:
                    found.append(hit)
        return found

    def _detect_lolbin_chain(
        self,
        beh: dict,
        events: list[dict],
        tree_index: dict[str, Any],
    ) -> dict | None:
        lolbins = beh.get("lolbins") or []
        min_distinct = int(beh.get("min_distinct") or 2)
        scope = (beh.get("scope") or "process_tree").lower()

        def scan(chain: list[dict]) -> dict | None:
            present: dict[str, list[int]] = {}
            for ev in chain:
                text = f"{ev.get('image') or ''} {ev.get('command_line') or ''}".lower()
                for lb in lolbins:
                    name = lb.get("name")
                    tokens = [t.lower() for t in (lb.get("tokens") or [])]
                    if any(tok in text for tok in tokens):
                        present.setdefault(name, []).append(ev.get("_index"))
            if len(present) >= min_distinct:
                return {
                    "id": beh.get("id"),
                    "type": beh.get("title") or "LOLBins Chain",
                    "severity": (beh.get("severity") or "high").upper(),
                    "weight": beh.get("weight", 24),
                    "details": f"Rilevati più LOLBins: {', '.join(sorted(present))}",
                    "mitre": beh.get("mitre") or [],
                    "lolbins": present,
                    "event_indices": sorted(
                        {i for idxs in present.values() for i in idxs}
                    ),
                }
            return None

        if scope == "timeline":
            return scan(sorted(events, key=lambda e: e.get("_order", 0)))

        best = None
        seen = set()
        for path in tree_index.get("paths", {}).values():
            key = tuple(e.get("_index") for e in path)
            if key in seen:
                continue
            seen.add(key)
            cand = scan(path)
            if cand and (
                best is None or len(cand["lolbins"]) > len(best["lolbins"])
            ):
                best = cand
        if best is None:
            best = scan(events)
        return best

    def _detect_generic_behavior(
        self,
        beh: dict,
        events: list[dict],
        hits: list[dict],
    ) -> dict | None:
        any_rules = set(beh.get("any_rules") or [])
        any_tokens = [str(t).lower() for t in (beh.get("any_tokens") or [])]
        matched_indices: list[int] = []
        matched_details: list[dict] = []

        rule_hit_ids = {h.get("rule_id") for h in hits}
        if any_rules and rule_hit_ids & any_rules:
            for h in hits:
                if h.get("rule_id") in any_rules:
                    matched_indices.append(h["event_index"])
                    matched_details.append(
                        {
                            "event_index": h["event_index"],
                            "field": h["field"],
                            "matched_token": h["matched_token"],
                            "rule_id": h["rule_id"],
                        }
                    )

        if any_tokens:
            for ev in events:
                text_map = {
                    "command_line": (ev.get("command_line") or "").lower(),
                    "image": (ev.get("image") or "").lower(),
                }
                for field, text in text_map.items():
                    for tok in any_tokens:
                        if tok in text:
                            matched_indices.append(ev["_index"])
                            matched_details.append(
                                {
                                    "event_index": ev["_index"],
                                    "field": field,
                                    "matched_token": tok,
                                }
                            )
                            break

        if not matched_indices:
            return None

        uniq = sorted(set(matched_indices))
        return {
            "id": beh.get("id"),
            "type": beh.get("title") or beh.get("id"),
            "severity": (beh.get("severity") or "medium").upper(),
            "weight": beh.get("weight", 18),
            "details": beh.get("description")
            or f"Attività compatibile con {beh.get('title') or 'behavior'}",
            "mitre": beh.get("mitre") or [],
            "event_indices": uniq,
            "evidence": matched_details[:10],
        }

    def _merge_special_into_techniques(self, techniques: list[dict], special_hits: list[dict]) -> list[dict]:
        by_id = {t.get("id"): t for t in techniques if t.get("id")}
        for h in special_hits:
            for mid in h.get("mitre") or []:
                key = str(mid).upper()
                if not key.startswith("T"):
                    continue
                conf = float(h.get("confidence") or 0.5)
                weight = float(h.get("weight") or 12)
                sev = h.get("severity") or "medium"
                if key not in by_id:
                    tech_meta = {}
                    if self.kg is not None:
                        tech_meta = self.kg.get_technique(key) or {}
                    by_id[key] = {
                        "id": key,
                        "name": tech_meta.get("name") or key,
                        "description": tech_meta.get("description", ""),
                        "severity": sev,
                        "weight": weight,
                        "confidence": conf,
                        "hit_count": 1,
                        "evidence": [{
                            "event_index": h.get("event_index"),
                            "field": h.get("field"),
                            "matched_token": h.get("matched_token"),
                            "confidence": conf,
                            "rule_id": h.get("rule_id"),
                            "detector": h.get("detector"),
                        }],
                        "source_detectors": [h.get("detector")],
                    }
                else:
                    bucket = by_id[key]
                    bucket["hit_count"] = int(bucket.get("hit_count") or 0) + 1
                    bucket["confidence"] = max(float(bucket.get("confidence") or 0), conf)
                    bucket["weight"] = max(float(bucket.get("weight") or 0), weight)
                    if self._severity_rank(sev) > self._severity_rank(bucket.get("severity")):
                        bucket["severity"] = sev
                    evs = bucket.setdefault("evidence", [])
                    if len(evs) < 8:
                        evs.append({
                            "event_index": h.get("event_index"),
                            "field": h.get("field"),
                            "matched_token": h.get("matched_token"),
                            "confidence": conf,
                            "rule_id": h.get("rule_id"),
                            "detector": h.get("detector"),
                        })
                    src = bucket.setdefault("source_detectors", [])
                    if h.get("detector") and h.get("detector") not in src:
                        src.append(h.get("detector"))
        return sorted(
            by_id.values(),
            key=lambda x: (float(x.get("confidence", 0)) * float(x.get("weight", 0)), x["id"]),
            reverse=True,
        )

