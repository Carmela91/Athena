"""Relational Knowledge Graph with SQLite persistence (SAD section 3)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Iterable, Optional


def default_db_path() -> Path:
    return Path(__file__).resolve().parents[1] / "data" / "kg" / "athena_kg.sqlite3"


class KnowledgeGraph:
    """Hybrid in-memory MITRE index + SQLite relational store."""

    def __init__(self, db_path: str | Path | None = None):
        self.techniques: dict[str, dict] = {}
        self.tactics: dict[str, dict] = {}
        self._bulk = False
        self.db_path = Path(db_path) if db_path else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._init_schema()
        self._hydrate_techniques_from_db()
        if not self.techniques:
            self._seed_modern_threat_links()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS nodes (
                node_key TEXT PRIMARY KEY,
                node_type TEXT NOT NULL,
                node_id TEXT NOT NULL,
                name TEXT,
                properties TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS edges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                src_key TEXT NOT NULL,
                rel TEXT NOT NULL,
                dst_key TEXT NOT NULL,
                properties TEXT,
                provenance TEXT,
                UNIQUE(src_key, rel, dst_key)
            );
            CREATE INDEX IF NOT EXISTS idx_nodes_type ON nodes(node_type);
            CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src_key);
            CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst_key);
            CREATE INDEX IF NOT EXISTS idx_edges_rel ON edges(rel);
            """
        )
        self._conn.commit()

    def _hydrate_techniques_from_db(self) -> None:
        rows = self._conn.execute(
            "SELECT node_id, name, properties FROM nodes WHERE node_type='technique'"
        ).fetchall()
        for row in rows:
            props = json.loads(row["properties"] or "{}")
            tid = str(row["node_id"]).upper()
            self.techniques[tid] = {
                "id": tid,
                "name": row["name"],
                "description": props.get("description", ""),
                "tactics": props.get("tactics", []),
            }

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass

    @staticmethod
    def _key(node_type: str, node_id: str) -> str:
        return f"{node_type}:{node_id}"

    def upsert_node(
        self,
        node_type: str,
        node_id: str,
        name: str | None = None,
        properties: dict | None = None,
    ) -> str:
        key = self._key(node_type, str(node_id))
        props = json.dumps(properties or {}, ensure_ascii=False)
        # Preserve non-empty properties on conflict when caller passes {}
        # (add_edge upserts endpoints without props and must not wipe CTI memory).
        self._conn.execute(
            """
            INSERT INTO nodes(node_key, node_type, node_id, name, properties)
            VALUES(?,?,?,?,?)
            ON CONFLICT(node_key) DO UPDATE SET
                name=COALESCE(excluded.name, nodes.name),
                properties=CASE
                    WHEN excluded.properties IS NULL OR excluded.properties IN ('', '{}')
                    THEN nodes.properties
                    ELSE excluded.properties
                END
            """,
            (key, node_type, str(node_id), name, props),
        )
        if not self._bulk:
            self._conn.commit()
        return key

    def add_edge(
        self,
        src_type: str,
        src_id: str,
        rel: str,
        dst_type: str,
        dst_id: str,
        properties: dict | None = None,
        provenance: str | None = None,
    ) -> None:
        src = self.upsert_node(src_type, src_id)
        dst = self.upsert_node(dst_type, dst_id)
        self._conn.execute(
            """
            INSERT OR IGNORE INTO edges(src_key, rel, dst_key, properties, provenance)
            VALUES(?,?,?,?,?)
            """,
            (
                src,
                rel.upper(),
                dst,
                json.dumps(properties or {}, ensure_ascii=False),
                provenance,
            ),
        )
        if not self._bulk:
            self._conn.commit()

    def get_node(self, node_type: str, node_id: str) -> dict | None:
        row = self._conn.execute(
            "SELECT * FROM nodes WHERE node_key=?",
            (self._key(node_type, node_id),),
        ).fetchone()
        if not row:
            return None
        return {
            "key": row["node_key"],
            "type": row["node_type"],
            "id": row["node_id"],
            "name": row["name"],
            "properties": json.loads(row["properties"] or "{}"),
        }

    def neighbors(
        self,
        node_type: str,
        node_id: str,
        rel: str | None = None,
        direction: str = "out",
    ) -> list[dict]:
        key = self._key(node_type, node_id)
        if direction == "in":
            sql = (
                "SELECT e.rel, e.properties, e.provenance, n.* FROM edges e "
                "JOIN nodes n ON n.node_key=e.src_key WHERE e.dst_key=?"
            )
            params: list[Any] = [key]
        else:
            sql = (
                "SELECT e.rel, e.properties, e.provenance, n.* FROM edges e "
                "JOIN nodes n ON n.node_key=e.dst_key WHERE e.src_key=?"
            )
            params = [key]
        if rel:
            sql += " AND e.rel=?"
            params.append(rel.upper())
        out = []
        for row in self._conn.execute(sql, params):
            out.append(
                {
                    "key": row["node_key"],
                    "type": row["node_type"],
                    "id": row["node_id"],
                    "name": row["name"],
                    "properties": json.loads(row["properties"] or "{}"),
                    "rel": row["rel"],
                    "edge_properties": json.loads(row["properties"] or "{}"),
                    "provenance": row["provenance"],
                }
            )
        return out

    def find_paths(
        self,
        start_type: str,
        start_id: str,
        max_depth: int = 3,
        limit: int = 20,
    ) -> list[list[str]]:
        start = self._key(start_type, start_id)
        if not self._conn.execute(
            "SELECT 1 FROM nodes WHERE node_key=?", (start,)
        ).fetchone():
            return []
        paths: list[list[str]] = []
        queue: list[tuple[str, list[str]]] = [(start, [start])]
        seen_edges: set[tuple[str, str, str]] = set()
        while queue and len(paths) < limit:
            node, path = queue.pop(0)
            if len(path) > 1:
                paths.append(path)
            if len(path) > max_depth:
                continue
            rows = list(
                self._conn.execute(
                    "SELECT rel, dst_key FROM edges WHERE src_key=?", (node,)
                ).fetchall()
            ) + list(
                self._conn.execute(
                    "SELECT rel, src_key AS dst_key FROM edges WHERE dst_key=?", (node,)
                ).fetchall()
            )
            for row in rows:
                nxt = row["dst_key"]
                edge = (node, row["rel"], nxt)
                if edge in seen_edges or nxt in path:
                    continue
                seen_edges.add(edge)
                queue.append((nxt, path + [nxt]))
        uniq, seen = [], set()
        for p in paths:
            t = tuple(p)
            if t not in seen:
                seen.add(t)
                uniq.append(p)
        return uniq[:limit]

    def stats(self) -> dict[str, int]:
        n = self._conn.execute("SELECT COUNT(*) c FROM nodes").fetchone()["c"]
        e = self._conn.execute("SELECT COUNT(*) c FROM edges").fetchone()["c"]
        return {"node_count": int(n), "edge_count": int(e)}

    def load_mitre(self, path: str | Path, include_stix_relationships: bool = False) -> int:
        if len(self.techniques) > 100:
            return len(self.techniques)

        data = json.loads(Path(path).read_text(encoding="utf-8"))
        self._bulk = True
        count = 0
        node_rows = []
        edge_rows = []

        for obj in data.get("objects", []):
            if obj.get("type") != "attack-pattern":
                continue
            tech_id = None
            for ref in obj.get("external_references", []) or []:
                if ref.get("source_name") == "mitre-attack":
                    tech_id = ref.get("external_id")
                    break
            if not tech_id:
                continue
            tech_id = tech_id.upper()
            tactics = [
                phase.get("phase_name")
                for phase in (obj.get("kill_chain_phases") or [])
                if phase.get("phase_name")
            ]
            name = obj.get("name") or tech_id
            desc = (obj.get("description") or "")[:800]
            self.techniques[tech_id] = {
                "id": tech_id,
                "name": name,
                "description": desc,
                "tactics": tactics,
            }
            props = json.dumps({"description": desc, "tactics": tactics}, ensure_ascii=False)
            node_rows.append((f"technique:{tech_id}", "technique", tech_id, name, props))
            for t in tactics:
                node_rows.append(
                    (f"tactic:{t}", "tactic", t, t.replace("-", " ").title(), "{}")
                )
                edge_rows.append(
                    (
                        f"technique:{tech_id}",
                        "BELONGS_TO",
                        f"tactic:{t}",
                        "{}",
                        "mitre-attack",
                    )
                )
            count += 1

        self._conn.executemany(
            """
            INSERT INTO nodes(node_key, node_type, node_id, name, properties)
            VALUES(?,?,?,?,?)
            ON CONFLICT(node_key) DO UPDATE SET
                name=COALESCE(excluded.name, nodes.name),
                properties=excluded.properties
            """,
            node_rows,
        )
        self._conn.executemany(
            """
            INSERT OR IGNORE INTO edges(src_key, rel, dst_key, properties, provenance)
            VALUES(?,?,?,?,?)
            """,
            edge_rows,
        )
        self._seed_modern_threat_links()
        self._conn.commit()
        self._bulk = False
        return count

    def get_technique(self, tech_id: str) -> dict | None:
        if not tech_id:
            return None
        key = str(tech_id).upper()
        if key in self.techniques:
            return self.techniques[key]
        node = self.get_node("technique", key)
        if not node:
            return None
        props = node.get("properties") or {}
        return {
            "id": key,
            "name": node.get("name"),
            "description": props.get("description", ""),
            "tactics": props.get("tactics", []),
        }

    def search_by_name(self, keyword: str) -> list[dict]:
        keyword = keyword.lower()
        return [
            t
            for t in self.techniques.values()
            if keyword in (t.get("name") or "").lower()
            or keyword in (t.get("id") or "").lower()
        ]

    def add_ioc(
        self,
        ioc_type: str,
        value: str,
        confidence: float = 0.5,
        source: str = "analysis",
        links: Optional[Iterable[tuple[str, str, str]]] = None,
    ) -> str:
        ioc_id = f"{ioc_type}:{value.lower()}"
        self.upsert_node(
            "ioc",
            ioc_id,
            value,
            {
                "type": ioc_type,
                "value": value,
                "confidence": confidence,
                "source": source,
            },
        )
        for rel, dst_type, dst_id in links or []:
            self.add_edge("ioc", ioc_id, rel, dst_type, dst_id, provenance=source)
        return ioc_id

    def add_detection_rule(
        self,
        rule_id: str,
        title: str,
        technique_ids: list[str] | None = None,
        rule_type: str = "athena",
    ) -> None:
        self.upsert_node("detection_rule", rule_id, title, {"type": rule_type})
        for tid in technique_ids or []:
            self.add_edge(
                "detection_rule",
                rule_id,
                "DETECTS",
                "technique",
                tid.upper(),
                provenance="rules_yaml",
            )

    def link_log_event(
        self,
        event_index: int,
        source_file: str,
        technique_ids: list[str] | None = None,
        ioc_ids: list[str] | None = None,
        properties: dict | None = None,
    ) -> str:
        eid = f"{Path(source_file).name}:{event_index}"
        self.upsert_node(
            "log_event",
            eid,
            f"event#{event_index}",
            properties or {"event_index": event_index, "source_file": source_file},
        )
        for tid in technique_ids or []:
            self.add_edge(
                "log_event",
                eid,
                "MATCHES",
                "technique",
                tid.upper(),
                provenance="correlation",
            )
        for ioc in ioc_ids or []:
            self.add_edge(
                "log_event",
                eid,
                "OBSERVES",
                "ioc",
                ioc,
                provenance="correlation",
            )
        return eid

    def insights_for_techniques(self, technique_ids: list[str]) -> dict[str, Any]:
        paths: list[list[str]] = []
        related_iocs: list[dict] = []
        related_actors: list[dict] = []
        detection_rules: list[dict] = []
        related_techniques: list[dict] = []
        seen_ioc, seen_actor, seen_rule = set(), set(), set()

        for tid in technique_ids:
            tid_u = tid.upper()
            tech = self.get_technique(tid_u)
            if tech:
                related_techniques.append(tech)
            paths.extend(self.find_paths("technique", tid_u, max_depth=2, limit=8))
            for n in self.neighbors("technique", tid_u, direction="in"):
                if n["type"] == "detection_rule" and n["id"] not in seen_rule:
                    seen_rule.add(n["id"])
                    detection_rules.append(n)
                if n["type"] == "ioc" and n["id"] not in seen_ioc:
                    seen_ioc.add(n["id"])
                    related_iocs.append(n)
                if n["type"] == "threat_actor" and n["id"] not in seen_actor:
                    seen_actor.add(n["id"])
                    related_actors.append(n)
            for n in self.neighbors("technique", tid_u, direction="out"):
                if n["type"] == "threat_actor" and n["id"] not in seen_actor:
                    seen_actor.add(n["id"])
                    related_actors.append(n)

        stats = self.stats()
        return {
            "paths": paths[:30],
            "related_techniques": related_techniques,
            "related_iocs": related_iocs[:50],
            "related_actors": related_actors[:30],
            "detection_rules": detection_rules[:50],
            "node_count": stats["node_count"],
            "edge_count": stats["edge_count"],
        }

    def _seed_modern_threat_links(self) -> None:
        was_bulk = self._bulk
        self._bulk = True
        seeds = [
            ("sigma-ps-enc", "Encoded PowerShell", ["T1059.001", "T1027"]),
            ("sigma-lsass-access", "LSASS Access", ["T1003.001"]),
            ("sigma-defender-disable", "Defender Tamper", ["T1562.001"]),
            ("sigma-wmi-remote", "WMI Remote Exec", ["T1047", "T1021"]),
            ("sigma-msbuild-proxy", "MSBuild Proxy Exec", ["T1127.001"]),
            ("sigma-rclone-exfil", "Cloud Exfil Tooling", ["T1567.002"]),
            ("sigma-browsers-cookie", "Browser Cookie Steal", ["T1539", "T1555.003"]),
        ]
        for rid, title, techs in seeds:
            self.add_detection_rule(rid, title, techs, rule_type="seed")
        for actor, techs in [
            ("APT29", ["T1059.001", "T1105", "T1078"]),
            ("FIN7", ["T1059.001", "T1047", "T1218.010"]),
            ("LockBit", ["T1486", "T1490", "T1083"]),
        ]:
            self.upsert_node("threat_actor", actor, actor, {"seed": True})
            for t in techs:
                self.add_edge(
                    "threat_actor", actor, "USES", "technique", t, provenance="seed"
                )
        if not was_bulk:
            self._conn.commit()
            self._bulk = False

    def iter_iocs(self):
        """Yield IOC nodes from SQLite."""
        rows = self._conn.execute(
            "SELECT * FROM nodes WHERE node_type='ioc'"
        ).fetchall()
        out = []
        for row in rows:
            out.append(
                {
                    "key": row["node_key"],
                    "type": row["node_type"],
                    "id": row["node_id"],
                    "name": row["name"],
                    "properties": __import__("json").loads(row["properties"] or "{}"),
                }
            )
        return out

    def find_ioc(self, ioc_type: str, value: str):
        ioc_type = (ioc_type or "").lower()
        value = (value or "").lower().strip()
        if not value:
            return None
        keys = [f"{ioc_type}:{value}", value]
        for k in keys:
            node = self.get_node("ioc", k if ":" in k else f"{ioc_type}:{k}")
            if node:
                return node
            # raw id lookup
            row = self._conn.execute(
                "SELECT * FROM nodes WHERE node_type='ioc' AND (node_id=? OR lower(name)=?)",
                (f"{ioc_type}:{value}", value),
            ).fetchone()
            if row:
                return {
                    "key": row["node_key"],
                    "type": row["node_type"],
                    "id": row["node_id"],
                    "name": row["name"],
                    "properties": __import__("json").loads(row["properties"] or "{}"),
                }
        return None

    def load_local_hash_iocs(self, path=None) -> int:
        from athena.engines.soc.detectors.hash_ioc import load_hash_iocs_file
        from pathlib import Path as P
        p = P(path) if path else P(__file__).resolve().parents[1] / "data" / "iocs" / "local_hash_iocs.json"
        return load_hash_iocs_file(p, self)

