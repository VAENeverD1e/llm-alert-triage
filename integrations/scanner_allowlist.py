"""
Authorized-scanner allowlist, read from the T1046 playbook.

The playbook table "### Authorized scanners / monitoring" is the single
source of truth: analysts edit the playbook, Stage 1 enrichment reads the
same table. For a network-scan alert this module reports EACH condition of
playbook Step 4 separately (source on list, hostname, time window, targets,
ports); it never returns a verdict. A scan from an allowlisted IP at the
wrong time or against out-of-scope ports must still look suspicious.

Checks run on REAL IPs. In benchmark runs the harness wraps this object in
the pseudonymizing proxy, which translates the pseudonymized alert IPs back
before they reach evaluate(). Results contain no IP addresses, so nothing
real leaks back to the LLM.
"""
import ipaddress
import logging
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

from integrations.elastic_client import _parse_timestamp

logger = logging.getLogger(__name__)

TABLE_HEADING = "### Authorized scanners / monitoring"
DAY_NAMES = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


@dataclass
class ScannerEntry:
    scanner: str
    source: Any                       # ipaddress network
    hostname: Optional[str]
    owner: str
    window_text: str
    window: Optional[Tuple[Set[int], int, int]]   # (weekdays, start_min, end_min); None = unparsed
    always: bool                      # 24/7
    targets_text: str
    targets: Optional[List[Any]]      # None = any
    ports_text: str
    ports: Optional[List[Tuple[int, int]]]  # None = any
    parse_errors: List[str]


def _parse_window(text: str) -> Tuple[bool, Optional[Tuple[Set[int], int, int]], Optional[str]]:
    t = text.strip()
    if t.lower() in ("24/7", "always", "any"):
        return True, None, None
    m = re.match(r"^(?P<days>[A-Za-z ,\-]+?)\s+(?P<s>\d{1,2}):(?P<sm>\d{2})\s*[–—-]\s*(?P<e>\d{1,2}):(?P<em>\d{2})$", t)
    if not m:
        return False, None, f"unrecognised window '{text}'"
    days_text = m.group("days").strip().lower()
    if days_text in ("daily", "everyday", "every day"):
        days = set(range(7))
    else:
        days = set()
        for part in re.split(r"\s*,\s*", days_text):
            bounds = [p.strip()[:3] for p in part.split("-")]
            if not all(b in DAY_NAMES for b in bounds):
                return False, None, f"unrecognised days '{m.group('days')}'"
            a, b = DAY_NAMES.index(bounds[0]), DAY_NAMES.index(bounds[-1])
            days.update(range(a, b + 1) if a <= b else list(range(a, 7)) + list(range(0, b + 1)))
    start = int(m.group("s")) * 60 + int(m.group("sm"))
    end = int(m.group("e")) * 60 + int(m.group("em"))
    return False, (days, start, end), None


def _parse_targets(text: str) -> Tuple[Optional[List[Any]], Optional[str]]:
    t = text.strip()
    if t.lower() in ("any", "all", "*"):
        return None, None
    nets = []
    for part in re.split(r"\s*,\s*", t):
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            return [], f"unrecognised target '{part}'"
    return nets, None


def _parse_ports(text: str) -> Tuple[Optional[List[Tuple[int, int]]], Optional[str]]:
    t = text.strip()
    if t.lower() in ("any", "all", "*"):
        return None, None
    ranges = []
    for part in re.split(r"\s*,\s*", t):
        m = re.match(r"^(\d{1,5})(?:\s*-\s*(\d{1,5}))?$", part)
        if not m:
            return [], f"unrecognised ports '{part}'"
        lo = int(m.group(1))
        ranges.append((lo, int(m.group(2) or lo)))
    return ranges, None


class ScannerAllowlist:
    def __init__(self, entries: List[ScannerEntry], host_resolver=None):
        self.entries = entries
        # Real (unproxied) ElasticClient used to check the source hostname.
        self.host_resolver = host_resolver

    # ── loading ────────────────────────────────────────────────────────

    @classmethod
    def from_playbook(cls, path: str, host_resolver=None) -> Optional["ScannerAllowlist"]:
        try:
            with open(path, "r", encoding="utf-8") as f:
                text = f.read()
        except OSError:
            logger.info(f"No scanner allowlist: {path} not found.")
            return None
        entries = cls.parse_table(text)
        if not entries:
            logger.warning(f"No '{TABLE_HEADING}' table rows found in {path}; scanner allowlist disabled.")
            return None
        for e in entries:
            for err in e.parse_errors:
                logger.warning(f"Scanner allowlist row '{e.scanner}': {err} (that condition will be reported as unknown).")
        return cls(entries, host_resolver=host_resolver)

    @staticmethod
    def parse_table(markdown: str) -> List[ScannerEntry]:
        idx = markdown.find(TABLE_HEADING)
        if idx == -1:
            return []
        rows: List[List[str]] = []
        for line in markdown[idx + len(TABLE_HEADING):].splitlines():
            s = line.strip()
            if s.startswith("#"):
                break
            if not s.startswith("|"):
                if rows:
                    break
                continue
            cells = [c.strip().strip("`") for c in s.strip("|").split("|")]
            rows.append(cells)
        if len(rows) < 3:
            return []
        header = [h.lower() for h in rows[0]]

        def col(name: str) -> int:
            for i, h in enumerate(header):
                if h.startswith(name):
                    return i
            raise KeyError(name)

        try:
            ci = {k: col(k) for k in ("scanner", "source ip", "hostname", "owner", "allowed window",
                                      "allowed targets", "allowed ports")}
        except KeyError as missing:
            logger.warning(f"Scanner allowlist table lacks column {missing}.")
            return []

        entries = []
        for cells in rows[2:]:  # skip header + separator
            if len(cells) < len(header):
                continue
            errors: List[str] = []
            try:
                source = ipaddress.ip_network(cells[ci["source ip"]], strict=False)
            except ValueError:
                logger.warning(f"Scanner allowlist row skipped: bad source IP '{cells[ci['source ip']]}'.")
                continue
            always, window, err = _parse_window(cells[ci["allowed window"]])
            if err:
                errors.append(err)
            targets, err = _parse_targets(cells[ci["allowed targets"]])
            if err:
                errors.append(err)
            ports, err = _parse_ports(cells[ci["allowed ports"]])
            if err:
                errors.append(err)
            entries.append(ScannerEntry(
                scanner=cells[ci["scanner"]],
                source=source,
                hostname=cells[ci["hostname"]] or None,
                owner=cells[ci["owner"]],
                window_text=cells[ci["allowed window"]],
                window=window,
                always=always,
                targets_text=cells[ci["allowed targets"]],
                targets=targets,
                ports_text=cells[ci["allowed ports"]],
                ports=ports,
                parse_errors=errors,
            ))
        return entries

    # ── evaluation ─────────────────────────────────────────────────────

    def evaluate(
        self,
        source_ip: Optional[str],
        destination_ip: Optional[str] = None,
        destination_port: Optional[int] = None,
        timestamp: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Per-condition result for the best-matching allowlist row:
        True / False, or None when a condition cannot be checked.
        """
        try:
            src = ipaddress.ip_address(source_ip) if source_ip else None
        except ValueError:
            src = None
        candidates = [e for e in self.entries if src is not None and src in e.source]
        if not candidates:
            return {"source_allowlisted": False}

        ts = _parse_timestamp(timestamp or "")
        hostname = self._resolve_hostname(source_ip)
        best: Optional[Dict[str, Any]] = None
        for e in candidates:
            checks = {
                "hostname_matches": (
                    None if not e.hostname or hostname is None else hostname.lower() == e.hostname.lower()
                ),
                "within_window": self._within_window(e, ts),
                "destination_in_scope": self._in_targets(e, destination_ip),
                "port_in_scope": self._in_ports(e, destination_port),
            }
            result = {
                "source_allowlisted": True,
                "scanner": e.scanner,
                "owner": e.owner,
                "window_text": e.window_text,
                "ports_text": e.ports_text,
                "alert_time_utc": ts.strftime("%a %H:%M") if ts else None,
                "destination_port": destination_port,
                **checks,
                # True only if every condition is verified; None if none failed but some are unknown
                "all_conditions_met": (
                    False if any(v is False for v in checks.values())
                    else True if all(v is True for v in checks.values()) else None
                ),
            }
            score = (result["all_conditions_met"] is True,
                     sum(v is True for v in checks.values()),
                     -sum(v is False for v in checks.values()))
            if best is None or score > best["_score"]:
                best = {**result, "_score": score}
        best.pop("_score")
        best["matching_rows"] = len(candidates)
        return best

    def _resolve_hostname(self, source_ip: Optional[str]) -> Optional[str]:
        if not self.host_resolver or not source_ip:
            return None
        try:
            return self.host_resolver.resolve_host_from_ip(source_ip)
        except Exception as e:  # enrichment must never break the pipeline
            logger.warning(f"Scanner allowlist hostname lookup failed: {e}")
            return None

    @staticmethod
    def _within_window(e: ScannerEntry, ts) -> Optional[bool]:
        if e.always:
            return True
        if e.window is None or ts is None:
            return None
        from datetime import timezone
        ts = ts.astimezone(timezone.utc)
        days, start, end = e.window
        minute = ts.hour * 60 + ts.minute
        if start <= end:
            return ts.weekday() in days and start <= minute < end
        # window crosses midnight: the part after midnight belongs to the previous day's window
        if minute >= start:
            return ts.weekday() in days
        return minute < end and (ts.weekday() - 1) % 7 in days

    @staticmethod
    def _in_targets(e: ScannerEntry, destination_ip: Optional[str]) -> Optional[bool]:
        if e.targets is None:
            return True
        if not e.targets or not destination_ip:
            return None
        try:
            dst = ipaddress.ip_address(destination_ip)
        except ValueError:
            return None
        return any(dst in net for net in e.targets)

    @staticmethod
    def _in_ports(e: ScannerEntry, port: Optional[int]) -> Optional[bool]:
        if e.ports is None:
            return True
        if not e.ports or port is None:
            return None
        return any(lo <= int(port) <= hi for lo, hi in e.ports)


def format_allowlist_evidence(result: Dict[str, Any]) -> str:
    """One factual evidence line for Stage 2; reports each condition, no verdict."""
    prefix = "Authorized-scanner check (PB-T1046 allowlist):"
    if not result.get("source_allowlisted"):
        return f"{prefix} the source IP is NOT on the authorized scanner allowlist."

    def yn(v: Optional[bool]) -> str:
        return "unknown" if v is None else ("yes" if v else "no")

    port = result.get("destination_port")
    return (
        f"{prefix} source IP is allowlisted as '{result['scanner']}' (owner {result['owner']}). "
        f"Source hostname matches: {yn(result['hostname_matches'])}. "
        f"Within allowed window ({result['window_text']}): {yn(result['within_window'])}"
        f"{' (alert at ' + result['alert_time_utc'] + ' UTC)' if result.get('alert_time_utc') else ''}. "
        f"Destination within allowed targets: {yn(result['destination_in_scope'])}. "
        f"Destination port {port if port is not None else 'unknown'} within allowed ports "
        f"({result['ports_text']}): {yn(result['port_in_scope'])}. "
        f"All playbook Step 4 conditions met: {yn(result['all_conditions_met'])}."
    )
