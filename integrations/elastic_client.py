"""
Elasticsearch / SIEM Integration Client.

Provides two things:
1. The original alert-fetching mock methods (kept for the orchestrator demo).
2. Real enrichment queries used by the Fact-Finding Agent to fill gaps the
   alert document itself does not carry:
   - get_process_creation_context(): resolves a process's own parent
     (name/executable/command_line/pid) by finding its Event ID 1
     (process creation) record, for Sysmon events that don't carry
     parent info inline (Event ID 3 NetworkConnect, 10 ProcessAccess,
     13 RegistryEvent). See docs/alert-schema-audit.md, Bug 5.
   - resolve_host_from_ip(): resolves a host.name from an IP address,
     for Suricata alerts which carry only source/destination IPs.
     See docs/alert-schema-audit.md, Bug 4.

Both enrichment methods return None (not an exception) when nothing is
found or the query fails, so a missing datapoint never crashes the
Fact-Finding Agent.
"""
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests

logger = logging.getLogger(__name__)

DEFAULT_INDEX = "logs-*"

# Windows event codes are not unique across channels: in the lab cluster
# event.code "1" and "3" also occur in system.system / system.application.
# Every Sysmon query is therefore pinned to the Sysmon dataset.
SYSMON_DATASET = "windows.sysmon_operational"
SECURITY_DATASET = "system.security"
LOGON_EVENT_CODES = ["4624", "4625", "4648"]
MAX_TOOL_RESULTS = 25


class ElasticQueryError(Exception):
    """Raised by the investigation tools when a query fails (as opposed to finding nothing)."""


def _parse_timestamp(timestamp: str) -> Optional[datetime]:
    if not timestamp:
        return None
    try:
        return datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        logger.warning(f"Could not parse timestamp for enrichment window: {timestamp!r}")
        return None


def _time_window(timestamp: str, window_minutes: int) -> Optional[Tuple[str, str]]:
    ts = _parse_timestamp(timestamp)
    if ts is None:
        return None
    delta = timedelta(minutes=window_minutes)
    fmt = "%Y-%m-%dT%H:%M:%S.%fZ"
    start = (ts - delta).astimezone(timezone.utc).strftime(fmt)
    end = (ts + delta).astimezone(timezone.utc).strftime(fmt)
    return start, end


class ElasticClient:
    """
    Interfaces with Elasticsearch to ingest alerts and to enrich them
    with context the alert document doesn't already contain.
    """

    def __init__(
        self,
        host: str = "http://localhost:9200",
        api_key: str = "",
        verify_ssl: bool = True,
    ):
        self.host = host.rstrip("/")
        self.api_key = api_key
        self.verify_ssl = verify_ssl
        if not verify_ssl:
            logger.warning(
                "Elasticsearch TLS certificate verification is disabled; "
                "use only in an isolated lab environment."
            )
        logger.info(f"Initialized ElasticClient targeting host: {self.host}")

    # ── Low-level search helper ─────────────────────────────────────────

    def _search_checked(self, query: Dict[str, Any], index: str = DEFAULT_INDEX) -> List[Dict[str, Any]]:
        """
        Runs a raw ES query and returns the hit list. Raises ElasticQueryError
        on any transport/HTTP/decoding error, so callers that must tell
        "query failed" apart from "query found nothing" (the agentic
        investigator) can do so.
        """
        url = f"{self.host}/{index}/_search"
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"ApiKey {self.api_key}"

        try:
            request_options = {"headers": headers, "json": query, "timeout": 10}
            if not self.verify_ssl:
                request_options["verify"] = False
            resp = requests.post(url, **request_options)
            resp.raise_for_status()
            return resp.json().get("hits", {}).get("hits", [])
        except (requests.exceptions.RequestException, ValueError) as e:
            raise ElasticQueryError(f"query against {url} failed: {e}") from e

    def _search(self, query: Dict[str, Any], index: str = DEFAULT_INDEX) -> List[Dict[str, Any]]:
        """
        Lenient variant used by the deterministic enrichment: never raises.
        On error it logs a warning and returns [] so callers can treat
        "query failed" and "query found nothing" the same way (both resolve
        to None for the enrichment field).
        """
        try:
            return self._search_checked(query, index=index)
        except ElasticQueryError as e:
            logger.warning(f"Elastic enrichment query failed: {e}")
            return []

    def ping(self) -> bool:
        """Checks if Elasticsearch instance is reachable."""
        try:
            headers = {"Content-Type": "application/json"}
            if self.api_key:
                headers["Authorization"] = f"ApiKey {self.api_key}"
            request_options = {"headers": headers, "timeout": 3}
            if not self.verify_ssl:
                request_options["verify"] = False
            resp = requests.get(f"{self.host}/", **request_options)
            return resp.status_code == 200
        except Exception:
            return False

    def get_alert_by_id(
        self,
        alert_id: str,
        index: str = ".alerts-security.alerts-*"
    ) -> Optional[Dict[str, Any]]:
        """
        Fetches the complete raw alert document from Elasticsearch by alert ID or Kibana alert UUID.
        Solves the Kibana webhook template constraint where only alert_id is transmitted.
        """
        if not alert_id:
            return None

        clean_id = str(alert_id).strip()
        query = {
            "query": {
                "bool": {
                    "should": [
                        {"term": {"_id": clean_id}},
                        {"term": {"kibana.alert.uuid": clean_id}},
                        {"term": {"kibana.alert.rule.uuid": clean_id}},
                        {"match": {"kibana.alert.uuid": clean_id}},
                    ],
                    "minimum_should_match": 1,
                }
            },
            "size": 1,
        }
        hits = self._search(query, index=index)
        if hits:
            return hits[0]
        return None

    # ── Enrichment: parent process via Event ID 1 correlation ──────────
    def fetch_new_alerts(
        self,
        since: str,
        index: str = ".alerts-security.alerts-*",
        size: int = 50,
    ) -> List[Dict[str, Any]]:
        """Trả về các alert có @timestamp >= since, cũ trước mới sau."""
        query = {
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {"gte": since}}}
            ]}},
            "sort": [{"@timestamp": {"order": "asc"}}],
            "size": size,
        }
        return self._search(query, index=index)
        
    def get_process_creation_context(
        self,
        entity_id: Optional[str] = None,
        pid: Optional[int] = None,
        host_name: Optional[str] = None,
        timestamp: Optional[str] = None,
        window_minutes: int = 5,
    ) -> Optional[Dict[str, Any]]:
        """
        Finds the Event ID 1 (process creation) record for the process
        that raised the alert, and returns THAT record's parent process
        fields. This is what supplies "parent process" for Event ID 3,
        10 and 13 alerts, which never carry process.parent.* themselves
        -- only the process's own Event ID 1 record does.

        Correlates on process.entity_id (Sysmon ProcessGuid) when
        available, since that's a stable 1:1 key; falls back to
        pid + host_name + a time window around the alert timestamp.

        Returns None (never raises) if nothing matches, if the matched
        record has no parent recorded, or if the query itself fails.
        """
        must: List[Dict[str, Any]] = [
            {"term": {"event.code": "1"}},
            {"term": {"event.dataset": SYSMON_DATASET}},
        ]

        if entity_id:
            must.append({"term": {"process.entity_id": entity_id}})
        else:
            if pid is None and not host_name:
                logger.warning(
                    "get_process_creation_context called with no entity_id, "
                    "pid, or host_name -- refusing to run an unscoped query."
                )
                return None
            if pid is not None:
                must.append({"term": {"process.pid": pid}})
            if host_name:
                must.append({"term": {"host.name": host_name}})
            window = _time_window(timestamp, window_minutes) if timestamp else None
            if window:
                start, end = window
                must.append({"range": {"@timestamp": {"gte": start, "lte": end}}})

        query = {
            "query": {"bool": {"must": must}},
            "size": 1,
            "sort": [{"@timestamp": {"order": "desc"}}],
        }

        hits = self._search(query)
        if not hits:
            return None

        process = hits[0].get("_source", {}).get("process", {})
        parent = process.get("parent") or {}
        if not parent.get("name"):
            return None

        return {
            "name": parent.get("name"),
            "executable": parent.get("executable"),
            "command_line": parent.get("command_line"),
            "pid": parent.get("pid"),
        }

    # ── Enrichment: host resolution from IP (Suricata alerts) ──────────

    def resolve_host_from_ip(self, ip: str, window_minutes: int = 1440) -> Optional[str]:
        """
        Suricata alerts carry only source/destination IPs, no host.name
        (see docs/alert-schema-audit.md, Bug 4). This looks for any
        recent endpoint (Sysmon/Winlogbeat) document whose host.ip
        includes the given address, and returns that host's name.

        Returns None (never raises) if no match is found or the query
        fails.
        """
        if not ip:
            return None

        query = {
            "query": {
                "bool": {
                    "must": [
                        {"term": {"host.ip": ip}},
                        {"exists": {"field": "host.name"}},
                    ]
                }
            },
            "size": 1,
            "sort": [{"@timestamp": {"order": "desc"}}],
        }

        hits = self._search(query)
        if not hits:
            return None
        return hits[0].get("_source", {}).get("host", {}).get("name")

    # ── Investigation tools (used by the agentic Fact-Finding Agent) ──
    #
    # Unlike the enrichment methods above, these raise ElasticQueryError
    # when the query fails and return [] only when nothing matched, so the
    # agent never mistakes an outage for "no activity". Every query is
    # read-only, built here from fixed templates (the LLM only supplies
    # parameter values), scoped to one host/process/user plus a time
    # window, and capped at MAX_TOOL_RESULTS hits.

    @staticmethod
    def _required_window(timestamp: Optional[str], window_minutes: int) -> Tuple[str, str]:
        window = _time_window(timestamp or "", window_minutes)
        if window is None:
            raise ValueError("a parseable alert timestamp is required to scope this query")
        return window

    @staticmethod
    def _size(size: int) -> int:
        return max(1, min(int(size), MAX_TOOL_RESULTS))

    def get_child_processes(
        self,
        host_name: str,
        timestamp: str,
        entity_id: Optional[str] = None,
        pid: Optional[int] = None,
        window_minutes: int = 10,
        size: int = 10,
    ) -> List[Dict[str, Any]]:
        """Processes created (Sysmon Event ID 1) by the given parent process on one host."""
        if not host_name:
            raise ValueError("host_name is required")
        if not entity_id and pid is None:
            raise ValueError("entity_id or pid of the parent process is required")
        start, end = self._required_window(timestamp, window_minutes)
        parent_clause = (
            {"term": {"process.parent.entity_id": entity_id}}
            if entity_id
            else {"term": {"process.parent.pid": pid}}
        )
        query = {
            "query": {"bool": {"filter": [
                {"term": {"event.dataset": SYSMON_DATASET}},
                {"term": {"event.code": "1"}},
                {"term": {"host.name": host_name}},
                parent_clause,
                {"range": {"@timestamp": {"gte": start, "lte": end}}},
            ]}},
            "sort": [{"@timestamp": {"order": "asc"}}],
            "size": self._size(size),
            "_source": ["@timestamp", "process.name", "process.executable", "process.command_line",
                        "process.pid", "process.entity_id", "user.name"],
        }
        results = []
        for hit in self._search_checked(query):
            src = hit.get("_source", {})
            proc = src.get("process", {})
            results.append({
                "timestamp": src.get("@timestamp"),
                "name": proc.get("name"),
                "executable": proc.get("executable"),
                "command_line": proc.get("command_line"),
                "pid": proc.get("pid"),
                "entity_id": proc.get("entity_id"),
                "user": (src.get("user") or {}).get("name"),
            })
        return results

    def get_network_connections(
        self,
        host_name: str,
        timestamp: str,
        entity_id: Optional[str] = None,
        window_minutes: int = 10,
        size: int = 10,
    ) -> List[Dict[str, Any]]:
        """Sysmon Event ID 3 network connections on one host, optionally for one process."""
        if not host_name:
            raise ValueError("host_name is required")
        start, end = self._required_window(timestamp, window_minutes)
        filters: List[Dict[str, Any]] = [
            {"term": {"event.dataset": SYSMON_DATASET}},
            {"term": {"event.code": "3"}},
            {"term": {"host.name": host_name}},
            {"range": {"@timestamp": {"gte": start, "lte": end}}},
        ]
        if entity_id:
            filters.append({"term": {"process.entity_id": entity_id}})
        query = {
            "query": {"bool": {"filter": filters}},
            "sort": [{"@timestamp": {"order": "asc"}}],
            "size": self._size(size),
            "_source": ["@timestamp", "process.name", "process.pid", "process.entity_id",
                        "source.ip", "source.port", "destination.ip", "destination.port",
                        "network.transport", "network.direction"],
        }
        results = []
        for hit in self._search_checked(query):
            src = hit.get("_source", {})
            source, dest, net = src.get("source") or {}, src.get("destination") or {}, src.get("network") or {}
            results.append({
                "timestamp": src.get("@timestamp"),
                "process": (src.get("process") or {}).get("name"),
                "source": f"{source.get('ip')}:{source.get('port')}",
                "destination_ip": dest.get("ip"),
                "destination_port": dest.get("port"),
                "transport": net.get("transport"),
                "direction": net.get("direction"),
            })
        return results

    def get_host_timeline(
        self,
        host_name: str,
        timestamp: str,
        window_minutes: int = 5,
        size: int = 20,
    ) -> List[Dict[str, Any]]:
        """
        Compact chronological list of Sysmon events on one host, centred on
        the alert: the events closest before it and closest after it (half
        the budget each), so a busy host cannot push the alert moment out of
        the result set.
        """
        if not host_name:
            raise ValueError("host_name is required")
        start, end = self._required_window(timestamp, window_minutes)
        centre = _parse_timestamp(timestamp).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        total = self._size(size)
        source_fields = ["@timestamp", "event.code", "event.action", "process.name", "process.command_line",
                         "destination.ip", "destination.port", "file.path", "registry.path", "dns.question.name"]

        def half(range_clause: Dict[str, Any], order: str, n: int) -> List[Dict[str, Any]]:
            return self._search_checked({
                "query": {"bool": {"filter": [
                    {"term": {"event.dataset": SYSMON_DATASET}},
                    {"term": {"host.name": host_name}},
                    {"range": {"@timestamp": range_clause}},
                ]}},
                "sort": [{"@timestamp": {"order": order}}],
                "size": n,
                "_source": source_fields,
            })

        before = half({"gte": start, "lt": centre}, "desc", total // 2 or 1)
        after = half({"gte": centre, "lte": end}, "asc", total - (total // 2 or 1) or 1)
        results = []
        for hit in list(reversed(before)) + after:
            src = hit.get("_source", {})
            event, proc = src.get("event") or {}, src.get("process") or {}
            dest = src.get("destination") or {}
            target = (
                (src.get("file") or {}).get("path")
                or (src.get("registry") or {}).get("path")
                or ((src.get("dns") or {}).get("question") or {}).get("name")
                or (f"{dest.get('ip')}:{dest.get('port')}" if dest.get("ip") else None)
            )
            results.append({
                "timestamp": src.get("@timestamp"),
                "event_code": event.get("code"),
                "action": event.get("action"),
                "process": proc.get("name"),
                "command_line": proc.get("command_line"),
                "target": target,
            })
        return results

    def get_user_logons(
        self,
        user_name: str,
        timestamp: str,
        host_name: Optional[str] = None,
        window_minutes: int = 60,
        size: int = 10,
    ) -> List[Dict[str, Any]]:
        """Windows Security logon events (4624 success, 4625 failure, 4648 explicit credentials) for one user."""
        if not user_name:
            raise ValueError("user_name is required")
        start, end = self._required_window(timestamp, window_minutes)
        filters: List[Dict[str, Any]] = [
            {"term": {"event.dataset": SECURITY_DATASET}},
            {"terms": {"event.code": LOGON_EVENT_CODES}},
            {"bool": {"should": [
                {"term": {"user.name": user_name}},
                {"term": {"winlog.event_data.TargetUserName": user_name}},
            ], "minimum_should_match": 1}},
            {"range": {"@timestamp": {"gte": start, "lte": end}}},
        ]
        if host_name:
            filters.append({"term": {"host.name": host_name}})
        query = {
            "query": {"bool": {"filter": filters}},
            "sort": [{"@timestamp": {"order": "asc"}}],
            "size": self._size(size),
            "_source": ["@timestamp", "event.code", "event.outcome", "host.name", "source.ip",
                        "winlog.logon.type", "winlog.event_data.LogonType", "winlog.event_data.LogonProcessName"],
        }
        results = []
        for hit in self._search_checked(query):
            src = hit.get("_source", {})
            winlog = src.get("winlog") or {}
            event_data = winlog.get("event_data") or {}
            results.append({
                "timestamp": src.get("@timestamp"),
                "event_code": (src.get("event") or {}).get("code"),
                "outcome": (src.get("event") or {}).get("outcome"),
                "host": (src.get("host") or {}).get("name"),
                "source_ip": (src.get("source") or {}).get("ip"),
                "logon_type": (winlog.get("logon") or {}).get("type") or event_data.get("LogonType"),
                "logon_process": event_data.get("LogonProcessName"),
            })
        return results

    # ── Original mock methods (kept for orchestrator demo / backwards compat) ──

    def fetch_open_alerts(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Pulls recent unprocessed alerts from SIEM index.
        """
        logger.info(f"Fetching up to {limit} open alerts from Elasticsearch...")
        return [
            {
                "alert_id": "ALT-2001",
                "rule_id": "T1003.001",
                "rule_name": "LSASS Memory Dump Attempt",
                "severity": "critical",
                "timestamp": "2026-09-03T13:45:00Z",
                "host_name": "DB-SERVER-02",
                "user_name": "SYSTEM",
                "raw_event": {"process_name": "procdump64.exe", "target_process": "lsass.exe"},
            }
        ]

    def query_context_events(self, host_name: str, timestamp: str, window_minutes: int = 5) -> List[Dict[str, Any]]:
        """
        Queries surrounding process, network, and file system event logs
        for a host within timestamp +/- window. Retained as a mock for
        the orchestrator's demo/replay path; the Fact-Finding Agent's
        real enrichment now goes through get_process_creation_context()
        and resolve_host_from_ip() above.
        """
        logger.info(f"Querying context events for host={host_name} around {timestamp} (+/- {window_minutes}m)")
        return [
            {
                "timestamp": timestamp,
                "process": {"name": "procdump64.exe", "pid": 4812, "parent": "cmd.exe"},
                "user": {"name": "admin_user"},
            },
            {
                "timestamp": timestamp,
                "destination": {"ip": "192.168.1.50", "port": 445},
                "network": {"protocol": "smb"},
            },
        ]
