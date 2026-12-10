"""Optional local YARA scanner — evidence-first, no cloud."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

try:
    import yara  # type: ignore
except ImportError:  # pragma: no cover
    yara = None


def default_yara_dir() -> Path:
    return Path(__file__).resolve().parents[3] / "data" / "yara"


class YaraDetector:
    """
    Scan command-line/text blobs and optional on-disk images with local .yar rules.

    Optional dependency: yara-python
      pip install yara-python
      or: pip install -e ".[yara]"

    Disabled when:
      - yara-python not installed
      - ATHENA_DISABLE_YARA=1
      - no rules found
    """

    version = "1.0"
    SCAN_FIELDS = (
        "command_line",
        "image",
        "parent_image",
        "message",
        "query",
        "url",
        "CommandLine",
        "Image",
    )

    def __init__(
        self,
        rules_dir: str | Path | None = None,
        enable: bool | None = None,
        max_file_scans: int = 10,
        max_file_mb: int = 12,
    ):
        env_dis = os.environ.get("ATHENA_DISABLE_YARA", "").lower() in {"1", "true", "yes"}
        self.enabled = (enable if enable is not None else not env_dis)
        self.rules_dir = Path(rules_dir) if rules_dir else default_yara_dir()
        self.max_file_scans = max_file_scans
        self.max_file_mb = max_file_mb
        self.status = "ok"
        self.rules = None
        self.rule_files: list[str] = []
        self._compile_rules()

    def _compile_rules(self) -> None:
        if not self.enabled:
            self.status = "disabled"
            return
        if yara is None:
            self.status = "yara_not_installed"
            self.enabled = False
            return
        if not self.rules_dir.exists():
            self.status = "rules_dir_missing"
            self.enabled = False
            return
        files = sorted(
            list(self.rules_dir.glob("*.yar")) + list(self.rules_dir.glob("*.yara"))
        )
        if not files:
            self.status = "no_rules"
            self.enabled = False
            return
        filemap = {f"r{i}": str(f) for i, f in enumerate(files)}
        try:
            self.rules = yara.compile(filepaths=filemap)
            self.rule_files = [str(f) for f in files]
            self.status = "ok"
        except Exception as e:
            self.status = f"compile_error:{e}"
            self.enabled = False
            self.rules = None

    def scan_events(self, events: list[dict]) -> list[dict[str, Any]]:
        if not self.enabled or self.rules is None:
            return []

        hits: list[dict[str, Any]] = []
        files_scanned = 0
        seen = set()

        for ev in events:
            idx = ev.get("_index")
            if idx is None:
                continue

            # text fields
            for field in self.SCAN_FIELDS:
                val = ev.get(field)
                if not val:
                    continue
                text = str(val)
                if len(text) < 4:
                    continue
                try:
                    matches = self.rules.match(data=text.encode("utf-8", errors="ignore"))
                except Exception:
                    continue
                for m in matches:
                    hit = self._match_to_hit(m, idx, field, text[:240], target="memory_text")
                    key = (hit["rule_id"], idx, field, hit.get("matched_token"))
                    if key not in seen:
                        seen.add(key)
                        hits.append(hit)

            # optional on-disk PE/image path
            if files_scanned < self.max_file_scans:
                image = ev.get("image") or ev.get("Image")
                if image and self._is_scannable_path(str(image)):
                    files_scanned += 1
                    try:
                        matches = self.rules.match(filepath=str(image))
                    except Exception:
                        matches = []
                    for m in matches:
                        hit = self._match_to_hit(
                            m, idx, "image", str(image), target="file"
                        )
                        key = (hit["rule_id"], idx, "image", hit.get("matched_token"), "file")
                        if key not in seen:
                            seen.add(key)
                            hits.append(hit)
        return hits

    def _match_to_hit(self, match, event_index: int, field: str, snippet: str, target: str) -> dict:
        meta = {k: str(v) for k, v in (match.meta or {}).items()}
        rule_id = meta.get("athena_id") or f"yara-{match.rule}"
        severity = (meta.get("severity") or "medium").lower()
        try:
            confidence = float(meta.get("confidence") or 0.75)
        except ValueError:
            confidence = 0.75
        try:
            weight = float(meta.get("weight") or 20)
        except ValueError:
            weight = 20.0
        mitre = []
        for part in (meta.get("mitre") or "").replace(";", ",").split(","):
            part = part.strip()
            if part:
                mitre.append(part.upper() if part.upper().startswith("T") else part)
        strings = []
        for s in (match.strings or [])[:5]:
            # yara-python versions differ: StringMatch vs tuple
            ident = getattr(s, "identifier", None)
            if ident is None and isinstance(s, tuple) and len(s) >= 2:
                ident = s[1]
            if ident:
                strings.append(str(ident))
        token = ",".join(strings) if strings else match.rule
        return {
            "detector": "yara",
            "rule_id": rule_id,
            "title": f"YARA: {match.rule}",
            "severity": severity,
            "confidence": confidence,
            "weight": weight,
            "mitre": mitre or ["T1204"],
            "event_index": event_index,
            "field": field,
            "matched_token": token[:120],
            "snippet": snippet,
            "category": meta.get("category") or "yara",
            "tags": ["yara", "local", target],
            "metadata": {
                "yara_rule": match.rule,
                "yara_namespace": getattr(match, "namespace", None),
                "yara_strings": strings,
                "yara_meta": meta,
                "scan_target": target,
                "rules_dir": str(self.rules_dir),
            },
        }

    def _is_scannable_path(self, path_str: str) -> bool:
        p = Path(path_str)
        try:
            if not p.is_file():
                return False
            if p.stat().st_size > self.max_file_mb * 1024 * 1024:
                return False
            return p.suffix.lower() in {
                ".exe",
                ".dll",
                ".sys",
                ".scr",
                ".bin",
                ".dat",
                ".ps1",
                ".js",
                ".vbs",
                ".txt",
                ".bat",
                ".cmd",
            } or True
        except OSError:
            return False

    def info(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "status": self.status,
            "rules_dir": str(self.rules_dir),
            "rule_files": list(self.rule_files),
            "yara_installed": yara is not None,
        }
