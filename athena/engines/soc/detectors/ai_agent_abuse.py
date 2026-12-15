"""AI-agent-mediated attack heuristics — evidence-first, local."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any


def _basename(p: str) -> str:
    p = (p or "").replace("/", "\\")
    return p.split("\\")[-1] if p else "?"


class AiAgentAbuseDetector:
    """Detect AI-agent-mediated intrusion / tool abuse from telemetry."""

    version = "1.0"

    AGENT_IMAGE_RE = re.compile(
        r"(?i)\b(cursor|code\.exe|windsurf|claude|chatgpt|openai|copilot|gemini|"
        r"ollama|lmstudio|aider|autogen|crewai|langgraph|langchain|mcp-server|"
        r"npx|node\.exe|python\.exe|pythonw\.exe|deno\.exe|bun\.exe)\b"
    )
    AGENT_CMD_RE = re.compile(
        r"(?i)\b(mcp|model[-_]?context[-_]?protocol|tool_call|function_call|"
        r"agent[-_]?loop|autogen|crewai|langgraph|langchain|openai\s+api|anthropic|"
        r"chat\.completions|playwright|puppeteer|browser-use|computer[-_]?use|"
        r"ignore\s+(all\s+)?previous\s+instructions|system\s+prompt)\b"
    )
    LOLBIN_RE = re.compile(
        r"(?i)\b(powershell|pwsh|cmd\.exe|curl|wget|certutil|bitsadmin|mshta|"
        r"cscript|wscript|rundll32|regsvr32|schtasks|whoami|net\.exe)\b"
    )
    SECRET_RE = re.compile(
        r"(?i)(\.env|id_rsa|id_ed25519|\.aws[/\\]credentials|login\s*data|"
        r"cookies\.sqlite|web\.config|appsettings\.json|\.npmrc|\.netrc|ntds\.dit)"
    )
    LLM_DOMAIN_RE = re.compile(
        r"(?i)\b(api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|"
        r"api\.cohere\.ai|api\.mistral\.ai|openrouter\.ai|ollama\.|localhost:11434|"
        r"chatgpt\.com|claude\.ai)\b"
    )

    def scan_events(self, events: list[dict]) -> list[dict[str, Any]]:
        hits: list[dict[str, Any]] = []
        children_by_parent: dict[str, list[int]] = defaultdict(list)
        for ev in events:
            idx = ev.get("_index")
            if idx is None:
                continue
            image = str(ev.get("image") or ev.get("Image") or "")
            parent = str(ev.get("parent_image") or ev.get("ParentImage") or "")
            cmd = str(ev.get("command_line") or ev.get("CommandLine") or "")
            blob = " ".join([image, parent, cmd, str(ev.get("query") or ""), str(ev.get("destination_hostname") or "")])

            if self.AGENT_IMAGE_RE.search(parent) and self.LOLBIN_RE.search(image + " " + cmd):
                hits.append(self._hit(
                    "ai-agent-parent-lolbin",
                    "AI/agent-like parent spawned LOLBin/shell",
                    "high", 0.84, 28, ["T1059", "T1204"], idx, "parent_image",
                    f"{_basename(parent)} -> {_basename(image)}", blob[:240],
                    {"parent": parent, "image": image},
                ))
            m = self.AGENT_CMD_RE.search(cmd) or self.AGENT_CMD_RE.search(blob)
            if m:
                hits.append(self._hit(
                    "ai-agent-tooling-markers",
                    "AI agent / MCP / tool-call markers in command line",
                    "medium", 0.72, 18, ["T1059", "T1106"], idx, "command_line",
                    m.group(0)[:80], cmd[:240], {"marker": m.group(0)[:80]},
                ))
            if self.AGENT_IMAGE_RE.search(image + " " + parent) and self.SECRET_RE.search(cmd + " " + blob):
                sm = self.SECRET_RE.search(cmd + " " + blob)
                hits.append(self._hit(
                    "ai-agent-secret-touch",
                    "Agent-like process accessed secret/credential path",
                    "high", 0.86, 30, ["T1552", "T1555"], idx, "command_line",
                    (sm.group(0) if sm else "secret")[:80], cmd[:240], {},
                ))
            dm = self.LLM_DOMAIN_RE.search(blob)
            if dm:
                hits.append(self._hit(
                    "ai-llm-api-contact",
                    "Contact with LLM/AI API endpoint in event context",
                    "low", 0.55, 10, ["T1071", "T1102"], idx, "network",
                    dm.group(0)[:80], blob[:240], {"domain": dm.group(0)[:80]}, "ai_network",
                ))
            pguid = str(ev.get("parent_process_guid") or ev.get("ParentProcessGuid") or parent or "")
            if pguid and self.LOLBIN_RE.search(image + " " + cmd):
                children_by_parent[pguid].append(int(idx))

        for parent_key, idxs in children_by_parent.items():
            if len(idxs) >= 4:
                hits.append(self._hit(
                    "ai-agent-tool-loop",
                    "Rapid multi-tool LOLBin burst from same parent (agentic loop-like)",
                    "high", 0.8, 26, ["T1059", "T1106", "T1204"], idxs[0], "process_tree",
                    f"children={len(idxs)}", f"parent={parent_key[:60]} events={idxs[:12]}",
                    {"child_event_indices": idxs[:20], "child_count": len(idxs)},
                ))
        return self._dedupe(hits)


    def _hit(self, rid, title, sev, conf, weight, mitre, idx, field, token, snippet, meta, category="ai_agent"):
        return {
            "detector": "ai_agent_abuse",
            "rule_id": rid,
            "title": title,
            "severity": sev,
            "confidence": conf,
            "weight": weight,
            "mitre": list(mitre),
            "event_index": idx,
            "field": field,
            "matched_token": token,
            "snippet": snippet,
            "category": category,
            "tags": ["ai", "agent", category],
            "metadata": meta or {},
        }

    @staticmethod
    def _dedupe(hits: list[dict]) -> list[dict]:
        seen = set()
        out = []
        for h in hits:
            key = (h.get("rule_id"), h.get("event_index"), str(h.get("matched_token")))
            if key in seen:
                continue
            seen.add(key)
            out.append(h)
        return out
