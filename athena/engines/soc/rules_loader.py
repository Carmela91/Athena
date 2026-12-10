"""Load versioned YAML/JSON detection rules and optional allowlists."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:  # pragma: no cover - optional until installed
    yaml = None


def default_data_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "data"


def _read_document(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix in {".yaml", ".yml"}:
        if yaml is None:
            raise ImportError(
                "PyYAML is required to load YAML rules. Install with: pip install pyyaml"
            )
        data = yaml.safe_load(text) or {}
    elif suffix == ".json":
        data = json.loads(text)
    else:
        raise ValueError(f"Unsupported rules format: {path}")
    if not isinstance(data, dict):
        raise ValueError(f"Rules document must be a mapping: {path}")
    return data


class RulesBundle:
    """In-memory bundle of versioned detection content."""

    def __init__(
        self,
        technique_rules: list[dict[str, Any]] | None = None,
        sequences: list[dict[str, Any]] | None = None,
        behaviors: list[dict[str, Any]] | None = None,
        allowlist: dict[str, Any] | None = None,
        versions: dict[str, str] | None = None,
        sources: list[str] | None = None,
    ):
        self.technique_rules = technique_rules or []
        self.sequences = sequences or []
        self.behaviors = behaviors or []
        self.allowlist = allowlist or {"version": "0", "enabled": False, "entries": []}
        self.versions = versions or {}
        self.sources = sources or []

    @property
    def rules_by_id(self) -> dict[str, dict[str, Any]]:
        return {r["id"]: r for r in self.technique_rules if r.get("id")}


def load_rules_bundle(
    rules_dir: str | Path | None = None,
    allowlist_path: str | Path | None = None,
) -> RulesBundle:
    """
    Load technique/sequence/behavior rules from a directory.

    Expected files (any subset):
      techniques.yaml|json, sequences.yaml|json, behaviors.yaml|json
    Optional allowlist file (YAML/JSON).
    """
    base = Path(rules_dir) if rules_dir else default_data_dir() / "rules"
    if not base.is_absolute():
        base = (Path.cwd() / base).resolve()

    versions: dict[str, str] = {}
    sources: list[str] = []
    technique_rules: list[dict[str, Any]] = []
    sequences: list[dict[str, Any]] = []
    behaviors: list[dict[str, Any]] = []

    mapping = {
        "techniques": ("rules", technique_rules),
        "sequences": ("sequences", sequences),
        "behaviors": ("behaviors", behaviors),
    }

    for stem, (key, bucket) in mapping.items():
        path = _find_doc(base, stem)
        if path is None:
            continue
        doc = _read_document(path)
        versions[stem] = str(doc.get("version", "unknown"))
        sources.append(str(path))
        items = doc.get(key) or []
        if not isinstance(items, list):
            raise ValueError(f"'{key}' must be a list in {path}")
        bucket.extend(items)

    allowlist = {"version": "0", "enabled": False, "entries": []}
    al_path = (
        Path(allowlist_path)
        if allowlist_path
        else default_data_dir() / "allowlists" / "baseline.yaml"
    )
    if not al_path.is_absolute():
        al_path = (Path.cwd() / al_path).resolve()
    if al_path.exists():
        allowlist = _read_document(al_path)
        versions["allowlist"] = str(allowlist.get("version", "unknown"))
        sources.append(str(al_path))

    return RulesBundle(
        technique_rules=technique_rules,
        sequences=sequences,
        behaviors=behaviors,
        allowlist=allowlist,
        versions=versions,
        sources=sources,
    )


def _find_doc(directory: Path, stem: str) -> Path | None:
    for ext in (".yaml", ".yml", ".json"):
        candidate = directory / f"{stem}{ext}"
        if candidate.exists():
            return candidate
    return None
