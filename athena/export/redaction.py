"""Privacy redaction for exports (user/host/IP/path masking)."""

from __future__ import annotations

import copy
import hashlib
import re
from typing import Any

_IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
_EMAIL = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")
_USER_FIELD_KEYS = {
    "user",
    "User",
    "user_name",
    "UserName",
    "account",
    "AccountName",
    "TargetUserName",
    "SubjectUserName",
}
_HOST_FIELD_KEYS = {
    "host",
    "hostname",
    "computer",
    "Computer",
    "ComputerName",
    "WorkstationName",
    "destination_hostname",
}
_PATH_KEYS = {"image", "Image", "parent_image", "ParentImage", "path", "TargetFilename"}


def _tok(prefix: str, value: str) -> str:
    h = hashlib.sha1(str(value).encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"{prefix}_{h}"


def redact_text(text: str, *, salt: str = "athena") -> str:
    if not text:
        return text
    out = str(text)

    def ip_sub(m):
        return _tok("ip", m.group(0) + salt)

    def email_sub(m):
        return _tok("mail", m.group(0) + salt)

    out = _IPV4.sub(ip_sub, out)
    out = _EMAIL.sub(email_sub, out)
    # mask Windows user paths somewhat
    out = re.sub(
        r"(?i)(C:\\\\Users\\\\)([^\\\\]+)",
        lambda m: m.group(1) + _tok("user", m.group(2) + salt),
        out,
    )
    out = re.sub(
        r"(?i)(/home/)([^/]+)",
        lambda m: m.group(1) + _tok("user", m.group(2) + salt),
        out,
    )
    return out


def redact_value(key: str, value: Any, *, salt: str = "athena") -> Any:
    if value is None:
        return None
    if isinstance(value, dict):
        return redact_obj(value, salt=salt)
    if isinstance(value, list):
        return [redact_value(key, v, salt=salt) for v in value]
    if not isinstance(value, str):
        return value
    kl = key.lower()
    if key in _USER_FIELD_KEYS or kl in {"user", "username", "account"}:
        return _tok("user", value + salt)
    if key in _HOST_FIELD_KEYS or "hostname" in kl or kl == "computer":
        return _tok("host", value + salt)
    if key in _PATH_KEYS or kl.endswith("path") or kl in {"image", "parent_image"}:
        # keep basename extension hint only
        name = value.replace("/", "\\").split("\\")[-1]
        return f"REDACTED_PATH\\\\{_tok('file', name + salt)}"
    return redact_text(value, salt=salt)


def redact_obj(obj: Any, *, salt: str = "athena") -> Any:
    """Deep-copy and redact sensitive fields recursively."""
    data = copy.deepcopy(obj)

    def walk(node: Any, parent_key: str = "") -> Any:
        if isinstance(node, dict):
            out = {}
            for k, v in node.items():
                # never redact structural ids heavily needed for graph integrity? still mask values
                if k in {"evidence_id", "finding_id", "hypothesis_id", "case_id", "claim_id"}:
                    out[k] = v
                else:
                    out[k] = walk(v, str(k))
            return out
        if isinstance(node, list):
            return [walk(x, parent_key) for x in node]
        if isinstance(node, str):
            return redact_value(parent_key, node, salt=salt)
        return node

    red = walk(data)
    if isinstance(red, dict):
        red["_redacted"] = True
        red["_redaction"] = {"mode": "standard", "salt_tag": _tok("salt", salt)[:12]}
    return red
