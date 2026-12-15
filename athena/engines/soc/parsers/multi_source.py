"""Multi-source normalizer: Sysmon + Windows Security + DNS events."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from athena.engines.soc.sysmon_parser import SysmonParser

_DNS_QUERY_KEYS = ("query", "QueryName", "query_name", "dns_query", "DnsQueryName")
_IP_KEYS = ("destination_ip", "DestinationIp", "ip", "IpAddress", "dest_ip")


class MultiSourceParser:
    """Parse heterogeneous JSON into Athena-normalized events."""

    version = "1.0"
    MAX_EVENTS = 5000

    def __init__(self):
        self._sysmon = SysmonParser()

    def parse(self, filepath: str) -> list[dict]:
        path = Path(filepath)
        if not path.exists():
            return [{"error": f"File non trovato: {filepath}"}]
        suffix = path.suffix.lower()
        if suffix in {".xml", ".evtx"}:
            return self._sysmon.parse(str(path))
        if suffix != ".json":
            return self._sysmon.parse(str(path))
        try:
            raw = json.loads(path.read_text(encoding="utf-8-sig"))
        except Exception as e:
            return [{"error": f"Errore JSON: {e}"}]
        events = raw if isinstance(raw, list) else [raw]
        out: list[dict] = []
        for i, ev in enumerate(events[: self.MAX_EVENTS]):
            if not isinstance(ev, dict):
                continue
            if "error" in ev:
                out.append(ev)
                continue
            out.append(self.normalize_event(ev, index=i))
        return out or [{"error": "Nessun evento valido"}]

    def normalize_event(self, event: dict, index: int | None = None) -> dict:
        if any(
            k in event
            for k in (
                "Image",
                "image",
                "CommandLine",
                "command_line",
                "EventID",
                "event_id",
            )
        ):
            n = self._sysmon._normalize(event)
        else:
            n = {
                "event_id": event.get("event_id") or event.get("EventID"),
                "image": event.get("image") or event.get("Image"),
                "command_line": event.get("command_line") or event.get("CommandLine"),
                "user": event.get("user")
                or event.get("User")
                or event.get("TargetUserName"),
                "process_guid": event.get("process_guid") or event.get("ProcessGuid"),
                "parent_process_guid": event.get("parent_process_guid")
                or event.get("ParentProcessGuid"),
                "parent_image": event.get("parent_image") or event.get("ParentImage"),
                "utc_time": event.get("utc_time")
                or event.get("UtcTime")
                or event.get("TimeCreated"),
                "hashes": event.get("hashes") or event.get("Hashes"),
            }

        eid = str(n.get("event_id") or event.get("EventID") or "")
        channel = str(
            event.get("channel") or event.get("Channel") or event.get("LogName") or ""
        ).lower()
        provider = str(
            event.get("provider") or event.get("ProviderName") or ""
        ).lower()

        if eid in {"4624", "4625"} or "security" in channel:
            n = self._map_security_logon(n, event, eid)
        if eid in {"4688"}:
            n = self._map_security_process(n, event)
        if eid in {"5156", "5158"} or "dns" in channel or "dns" in provider:
            n = self._map_dns_or_network(n, event)

        for k in _DNS_QUERY_KEYS:
            if event.get(k) and not n.get("query"):
                n["query"] = str(event.get(k))
        for k in _IP_KEYS:
            if event.get(k) and not n.get("destination_ip"):
                n["destination_ip"] = str(event.get(k))

        if event.get("destination_hostname") and not n.get("destination_hostname"):
            n["destination_hostname"] = event.get("destination_hostname")
        if event.get("QueryName") and not n.get("query"):
            n["query"] = event.get("QueryName")

        n["source_type"] = self._infer_source_type(eid, channel, provider, event)
        if index is not None:
            n["_index"] = index
        for k in ("message", "Message", "url", "Url"):
            if event.get(k):
                key = "message" if k.lower() == "message" else k.lower()
                if key not in n:
                    n[key] = event.get(k)
        return n

    def _infer_source_type(
        self, eid: str, channel: str, provider: str, event: dict
    ) -> str:
        if eid.isdigit() and int(eid) in {1, 3, 5, 7, 8, 10, 11, 22, 23} and (
            "sysmon" in provider or event.get("Image") or event.get("image")
        ):
            return "sysmon"
        if eid in {"4624", "4625", "4688", "4648", "4672"} or "security" in channel:
            return "windows_security"
        if eid in {"22"} or "dns" in channel or "dns" in provider or event.get("QueryName"):
            return "dns"
        if event.get("query") or event.get("QueryName"):
            return "dns"
        return event.get("source_type") or "generic"

    def _map_security_logon(self, n: dict, event: dict, eid: str) -> dict:
        n["event_id"] = eid or n.get("event_id")
        n["user"] = (
            n.get("user")
            or event.get("TargetUserName")
            or event.get("SubjectUserName")
            or event.get("AccountName")
        )
        n["image"] = n.get("image") or event.get("ProcessName") or event.get("WorkstationName")
        if event.get("IpAddress"):
            n["destination_ip"] = event.get("IpAddress")
        if event.get("WorkstationName"):
            n["destination_hostname"] = event.get("WorkstationName")
        n["logon_type"] = event.get("LogonType") or event.get("logon_type")
        n["status"] = event.get("Status") or event.get("status")
        parts = [f"logon_event={eid}"]
        if n.get("user"):
            parts.append(f"user={n['user']}")
        if n.get("logon_type") is not None:
            parts.append(f"logon_type={n['logon_type']}")
        if n.get("destination_ip"):
            parts.append(f"ip={n['destination_ip']}")
        n["command_line"] = n.get("command_line") or " ".join(parts)
        return n

    def _map_security_process(self, n: dict, event: dict) -> dict:
        n["event_id"] = "4688"
        n["image"] = n.get("image") or event.get("NewProcessName") or event.get("ProcessName")
        n["command_line"] = (
            n.get("command_line")
            or event.get("CommandLine")
            or event.get("command_line")
            or ""
        )
        n["user"] = n.get("user") or event.get("SubjectUserName") or event.get("TargetUserName")
        n["parent_image"] = n.get("parent_image") or event.get("ParentProcessName")
        return n

    def _map_dns_or_network(self, n: dict, event: dict) -> dict:
        q = event.get("QueryName") or event.get("query") or event.get("query_name")
        if q:
            n["query"] = str(q)
            n["command_line"] = (n.get("command_line") or "") + f" dns_query={q}"
        if event.get("DestinationIp") or event.get("destination_ip"):
            n["destination_ip"] = event.get("DestinationIp") or event.get("destination_ip")
        return n
