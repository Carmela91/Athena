"""Evidence-first PE triage — static traits without full reverse engineering."""

from __future__ import annotations

import hashlib
import math
import struct
from pathlib import Path
from typing import Any

_SUSPICIOUS_IMPORTS = {
    "virtualalloc", "virtualprotect", "writeprocessmemory", "createremotethread",
    "ntcreatethreadex", "queueuserapc", "rtlcreateuserthread", "loadlibrarya",
    "loadlibraryw", "getprocaddress", "openprocess", "readprocessmemory",
    "setwindowshookex", "winexec", "shellexecutea", "shellexecutew",
    "internetopena", "internetopenw", "httpopenrequesta", "urldownloadtofilea",
    "cryptencrypt", "cryptacquirecontexta", "adjusttokenprivileges",
}

_PACKER_SECTIONS = {
    ".upx0", ".upx1", ".upx2", ".nsp0", ".nsp1", ".aspack", ".adata",
    ".vmp0", ".vmp1", ".themida", ".pec1", ".pec2", ".mpress1", ".mpress2",
    ".petite", ".mew",
}


def _shannon_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    ent = 0.0
    for c in freq:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def _imphash(dll_func_pairs: list[tuple[str, str]]) -> str | None:
    if not dll_func_pairs:
        return None
    parts = []
    for dll, func in sorted((d.lower(), f.lower()) for d, f in dll_func_pairs):
        if dll.endswith(".dll"):
            dll = dll[:-4]
        parts.append(f"{dll}.{func}")
    return hashlib.md5(",".join(parts).encode("utf-8", errors="ignore")).hexdigest()


def _rva_to_off(sections: list[dict], rva: int) -> int | None:
    for s in sections:
        va = s.get("_va")
        raw_ptr = s.get("_raw_ptr")
        if va is None or raw_ptr is None:
            continue
        span = max(int(s.get("virtual_size") or 0), int(s.get("raw_size") or 0), 1)
        if va <= rva < va + span:
            return int(raw_ptr) + (rva - int(va))
    return None


class PeTriageDetector:
    """Richer static PE triage when Image paths are readable. Not a disassembler."""

    version = "1.0"

    def __init__(self, max_files: int = 15, max_mb: int = 40):
        self.max_files = max_files
        self.max_mb = max_mb

    def scan_events(self, events: list[dict]) -> list[dict[str, Any]]:
        hits: list[dict[str, Any]] = []
        seen: set[str] = set()
        n = 0
        for ev in events:
            if n >= self.max_files:
                break
            idx = ev.get("_index")
            image = ev.get("image") or ev.get("Image")
            if not image:
                continue
            path_s = str(image)
            key = path_s.lower()
            if key in seen or not self._looks_like_pe_path(path_s):
                continue
            seen.add(key)
            n += 1
            report = self.triage_file(path_s)
            if report:
                hits.append(self._to_hit(report, idx))
        return hits

    @staticmethod
    def _looks_like_pe_path(image: str) -> bool:
        lower = image.lower()
        return lower.endswith((".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl")) and (
            "\\" in image or "/" in image or ":" in image
        )

    def triage_file(self, path_s: str) -> dict[str, Any] | None:
        path = Path(path_s)
        try:
            if not path.is_file():
                return None
            size = path.stat().st_size
            if size < 64 or size > self.max_mb * 1024 * 1024:
                return None
            data = path.read_bytes()
        except OSError:
            return None
        if data[:2] != b"MZ" or len(data) < 0x40:
            return None
        try:
            return self._parse_pe(path, data, size)
        except Exception:
            return None


    def _parse_pe(self, path: Path, data: bytes, size: int) -> dict[str, Any] | None:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return None
        coff = e_lfanew + 4
        machine = struct.unpack_from("<H", data, coff)[0]
        num_sections = struct.unpack_from("<H", data, coff + 2)[0]
        timestamp = struct.unpack_from("<I", data, coff + 4)[0]
        size_opt = struct.unpack_from("<H", data, coff + 16)[0]
        characteristics = struct.unpack_from("<H", data, coff + 18)[0]
        opt = coff + 20
        if opt + 2 > len(data):
            return None
        optional_magic = struct.unpack_from("<H", data, opt)[0]
        pe32plus = optional_magic == 0x20B
        dd = opt + (112 if pe32plus else 96)
        import_rva = 0
        if dd + 16 <= opt + size_opt and dd + 16 <= len(data):
            import_rva = struct.unpack_from("<I", data, dd + 8)[0]
        sec_off = e_lfanew + 24 + size_opt
        sections: list[dict] = []
        for i in range(min(num_sections, 32)):
            off = sec_off + i * 40
            if off + 40 > len(data):
                break
            sec = data[off:off + 40]
            name = sec[:8].split(b"\x00", 1)[0].decode("latin1", errors="ignore")
            vsize = struct.unpack_from("<I", sec, 8)[0]
            va = struct.unpack_from("<I", sec, 12)[0]
            raw_size = struct.unpack_from("<I", sec, 16)[0]
            raw_ptr = struct.unpack_from("<I", sec, 20)[0]
            chars = struct.unpack_from("<I", sec, 36)[0]
            chunk = b""
            if raw_ptr and raw_size and raw_ptr < len(data):
                chunk = data[raw_ptr:raw_ptr + min(raw_size, 65536)]
            ent = _shannon_bytes(chunk) if chunk else 0.0
            sections.append({
                "name": name, "virtual_size": vsize, "raw_size": raw_size,
                "entropy": round(ent, 3), "chars": hex(chars),
                "executable": bool(chars & 0x20000000),
                "writable": bool(chars & 0x80000000),
                "readable": bool(chars & 0x40000000),
                "_va": va, "_raw_ptr": raw_ptr,
            })
        imports = self._parse_imports(data, sections, import_rva, pe32plus)
        dll_func = [(i["dll"], f) for i in imports for f in (i.get("functions") or [])]
        imphash = _imphash(dll_func)
        suspicious_imports = sorted({
            f"{i['dll']}:{fn}" for i in imports for fn in (i.get("functions") or [])
            if fn.lower() in _SUSPICIOUS_IMPORTS
        })[:20]
        packer_secs = sorted({s["name"].lower() for s in sections if s["name"].lower() in _PACKER_SECTIONS})
        high_ent = [s for s in sections if s["entropy"] >= 7.0]
        rwx = [s for s in sections if s["executable"] and s["writable"]]
        signals: list[str] = []
        conf, weight, sev = 0.4, 8, "low"
        if packer_secs:
            signals.append("packer-like sections: " + ", ".join(packer_secs)); conf += 0.22; weight += 16; sev = "high"
        if high_ent:
            signals.append("high-entropy sections: " + ", ".join(f"{s['name']}({s['entropy']})" for s in high_ent[:6])); conf += 0.14; weight += 10; sev = "high" if sev == "low" else sev
        if rwx:
            signals.append("RWX sections: " + ", ".join(s["name"] for s in rwx[:6])); conf += 0.16; weight += 12; sev = "high"
        if suspicious_imports:
            signals.append("suspicious imports: " + ", ".join(suspicious_imports[:8])); conf += min(0.2, 0.04 * len(suspicious_imports)); weight += min(18, 3 * len(suspicious_imports)); sev = "high" if len(suspicious_imports) >= 2 else ("medium" if sev == "low" else sev)
        if characteristics & 0x2000 and path.suffix.lower() == ".exe":
            signals.append("IMAGE_FILE_DLL characteristic on .exe"); conf += 0.06; weight += 4
        machine_map = {0x14C: "i386", 0x8664: "amd64", 0xAA64: "arm64", 0x1C0: "arm", 0x1C4: "armnt"}
        pub_sections = [{k: v for k, v in s.items() if not k.startswith("_")} for s in sections]
        meta = {
            "path": str(path), "size": size, "machine": hex(machine),
            "machine_name": machine_map.get(machine, "unknown"), "timestamp": timestamp,
            "optional_magic": hex(optional_magic), "pe32plus": pe32plus,
            "characteristics": hex(characteristics), "sections": pub_sections[:16],
            "section_names": [s["name"] for s in sections],
            "imports_dlls": [i["dll"] for i in imports][:20],
            "import_count": sum(len(i.get("functions") or []) for i in imports),
            "imphash": imphash, "suspicious_imports": suspicious_imports,
            "packer_sections": packer_secs, "signals": signals,
            "sha256": hashlib.sha256(data).hexdigest() if size <= 25 * 1024 * 1024 else None,
        }
        return {"severity": sev if signals else "low", "confidence": min(0.95, conf) if signals else 0.38,
                "weight": weight if signals else 5,
                "title": "Suspicious PE triage traits" if signals else "PE triage report (no strong static red flags)",
                "signals": signals, "metadata": meta}


    def _parse_imports(self, data: bytes, sections: list[dict], import_rva: int, pe32plus: bool) -> list[dict[str, Any]]:
        if not import_rva:
            return []
        file_off = _rva_to_off(sections, import_rva)
        if file_off is None or file_off + 20 > len(data):
            return []
        imports = []
        off = file_off
        for _ in range(40):
            if off + 20 > len(data):
                break
            oft, _t, _n, name_rva, ft = struct.unpack_from("<IIIII", data, off)
            if oft == 0 and name_rva == 0 and ft == 0:
                break
            name_off = _rva_to_off(sections, name_rva)
            dll = ""
            if name_off is not None and name_off < len(data):
                end = data.find(b"\x00", name_off, name_off + 128)
                dll = data[name_off: end if end != -1 else name_off + 16].decode("latin1", errors="ignore")
            funcs = self._parse_thunks(data, sections, oft or ft, pe32plus)
            if dll:
                imports.append({"dll": dll, "functions": funcs[:40]})
            off += 20
        return imports

    def _parse_thunks(self, data: bytes, sections: list[dict], thunk_rva: int, pe32plus: bool) -> list[str]:
        toff = _rva_to_off(sections, thunk_rva)
        if toff is None:
            return []
        funcs = []
        esize = 8 if pe32plus else 4
        for i in range(64):
            eoff = toff + i * esize
            if eoff + esize > len(data):
                break
            val = struct.unpack_from("<Q" if pe32plus else "<I", data, eoff)[0]
            if val == 0:
                break
            ordinal_bit = (1 << 63) if pe32plus else (1 << 31)
            if val & ordinal_bit:
                funcs.append(f"ord_{val & 0xFFFF}")
                continue
            hoff = _rva_to_off(sections, val & 0x7FFFFFFF)
            if hoff is None or hoff + 2 >= len(data):
                continue
            end = data.find(b"\x00", hoff + 2, hoff + 2 + 96)
            name = data[hoff + 2: end if end != -1 else hoff + 2 + 32]
            funcs.append(name.decode("ascii", errors="ignore"))
        return funcs

    def _to_hit(self, report: dict[str, Any], event_index: int | None) -> dict[str, Any]:
        meta = report.get("metadata") or {}
        signals = report.get("signals") or []
        return {
            "detector": "pe_triage",
            "rule_id": "pe-triage-suspicious" if signals else "pe-triage-report",
            "title": report.get("title") or "PE triage",
            "severity": report.get("severity") or "low",
            "confidence": float(report.get("confidence") or 0.4),
            "weight": int(report.get("weight") or 8),
            "mitre": ["T1027.002", "T1204", "T1036"] if signals else ["T1204"],
            "event_index": event_index,
            "field": "image",
            "matched_token": Path(str(meta.get("path") or "")).name or "pe",
            "snippet": "; ".join(signals) if signals else f"PE {meta.get('machine_name')} sections={len(meta.get('sections') or [])}",
            "category": "pe_triage",
            "tags": ["pe", "static", "triage"] + (["malware"] if signals else ["context"]),
            "metadata": meta,
        }
