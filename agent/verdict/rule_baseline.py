"""
B2: rule-based triage baseline (docs/baseline-b2.md, ADR-016).

Fixed rules written from each playbook's TP/FP criteria. B2 receives exactly
what the C3 configuration receives -- the sanitized alert and the
deterministic Stage 1 output -- and never the severity, the LLM, the agentic
tools or the prompt-injection flag.

Procedure for every technique (spec section 3):
  1. any hard TP rule holds            -> Escalate
  2. every Close-route condition holds -> Close
  3. otherwise                         -> Escalate
A condition that cannot be evaluated is not verified and never leads to Close.

Site tables (allowlists, inventories, site facts) are read from the playbook
files, the single source shared with the analyst and the LLM configurations.
"""
import base64
import binascii
import ipaddress
import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from agent.fact_finding.collector import ANOMALOUS_PARENTS
from agent.schemas.triage_schema import FactFindingOutput, NormalizedAlert, TriageDecision, VerdictOutput
from integrations.task_allowlist import (  # noqa: F401  (parse_schtasks re-exported for callers)
    _tokenize, normalize_action, parse_schtasks, read_table_after, task_short_name,
)

logger = logging.getLogger(__name__)

# ── shared vocabulary (spec section 5) ─────────────────────────────────

USER_WRITABLE_MARKERS = (
    "\\users\\", "\\appdata\\", "\\temp\\", "%temp%", "%tmp%", "%appdata%", "%localappdata%",
    "%userprofile%", "\\programdata\\", "\\downloads\\", "\\desktop\\", "\\public\\",
)
SHELL_PARENTS = frozenset(ANOMALOUS_PARENTS)

ENCODED_POWERSHELL = re.compile(r"(?i)(?:^|\s)-e(?:c|n\w*)?\s+[A-Za-z0-9+/]{8,}={0,2}|frombase64string")
DOWNLOAD_CRADLE = re.compile(
    r"(?i)downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\b|"
    r"invoke-restmethod|\birm\b|start-bitstransfer|bitsadmin|certutil(?:\.exe)?\s.*-urlcache|https?://"
)
URL = re.compile(r"(?i)https?://")
INVOKE_EXPRESSION = re.compile(r"(?i)\biex\b|invoke-expression")
ENCODED_ARG = re.compile(r"(?i)(?:^|\s)-e(?:c|n\w*)?\s+([A-Za-z0-9+/]{8,}={0,2})")

IMPERSONATED_TASK_NAMES = ("windowsupdate", "microsoftedgeupdate", "googleupdate", "onedrive", "defender", "systemupdate")
RANDOM_HEX = re.compile(r"(?i)^[0-9a-f]{8,}$")
GUID = re.compile(r"(?i)^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$")
VOWEL = re.compile(r"(?i)[aeiouy]")

# T1046
SENSITIVE_PORTS = frozenset({22, 445, 3389, 5985, 5986})

# T1003.001 (PB-T1003.001 allowlist)
LSASS_ALLOWLISTED_IMAGES = (
    re.compile(r"(?i)^c:\\windows\\system32\\svchost\.exe$"),
    re.compile(r"(?i)^c:\\windows\\system32\\wbem\\wmiprvse\.exe$"),
)
DEFENDER_IMAGE = re.compile(
    r"(?i)^c:\\(?:programdata\\microsoft\\windows defender\\platform\\[^\\]+|program files\\windows defender)\\msmpeng\.exe$"
)
LSASS_ALLOWED_TRACE_MODULES = frozenset({"cimwin32", "fastprox", "framedynos", "ntdll", "kernelbase"})
LSASS_DUMP_MODULES = ("comsvcs.dll", "dbghelp.dll", "dbgcore.dll", "mimilib.dll", "unknown")
LSASS_BAD_SOURCES = ("rundll32", "mimikatz", "procdump", "taskmgr")

# T1055.001
APPV_OR_INSTALLER_PARENTS = frozenset({"msiexec.exe", "appvclient.exe", "appvstreamingux.exe", "appvshnotify.exe"})
PRIVILEGED_TARGETS = ("lsass.exe", "winlogon.exe")

# T1059.001
OFFICE_PARENTS = frozenset({"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe"})

# T1071.001 (PB-T1071.001 TP list)
MALWARE_USER_AGENTS = ("httpbrowser/1.0", "wget/1.9+cvs-stable")
TROJAN_CATEGORY = "a network trojan was detected"
RFC1918 = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))

# T1547.001
RUN_KEY_SHELL_WRITERS = frozenset({"powershell.exe", "pwsh.exe", "cmd.exe", "reg.exe"})
INSTALLER_WRITERS = frozenset({"msiexec.exe", "setup.exe"})
PROGRAM_FILES = re.compile(r"(?i)^\"?c:\\program files(?: \(x86\))?\\")

# Where each table lives in its playbook (spec section 6, D2/D3).
PLAYBOOK_FILES = {
    "T1055.001": "PB-T1055.001-dll-injection.md",
    "T1059.001": "PB-T1059.001-powershell-fileless.md",
    "T1071.001": "PB-T1071.001-c2-beaconing.md",
    "T1547.001": "PB-T1547.001-run-key-persistence.md",
}
TABLE_MARKERS = {
    "site_facts_t1055": ("T1055.001", "### Site facts"),
    "management_tools": ("T1059.001", "### Authorized management tools"),
    "known_good_scripts": ("T1059.001", "### Known-good scripts"),
    "red_team_hosts": ("T1071.001", "### Red-team hosts"),
    "automation_user_agents": ("T1071.001", "### Authorized automation user agents"),
    "known_products": ("T1547.001", "### Known products"),
}


# ── playbook tables ────────────────────────────────────────────────────

class PlaybookInventory:
    """
    Site tables read from the playbooks. ``source_ip_listed`` takes a keyword
    ``source_ip`` so that the benchmark's pseudonymizing proxy can translate the
    alert's pseudonym back to the real address, as it does for the T1046 allowlist.
    """

    def __init__(self, tables: Dict[str, List[Dict[str, str]]]):
        self.tables = tables

    @classmethod
    def from_playbooks(cls, playbooks_dir: str = "playbooks") -> "PlaybookInventory":
        texts: Dict[str, str] = {}
        for tech, name in PLAYBOOK_FILES.items():
            path = os.path.join(playbooks_dir, name)
            try:
                with open(path, encoding="utf-8") as f:
                    texts[tech] = f.read()
            except OSError:
                logger.warning(f"B2: playbook {path} not found; its tables are empty")
                texts[tech] = ""
        return cls({key: read_table_after(texts[tech], marker) for key, (tech, marker) in TABLE_MARKERS.items()})

    def column(self, table: str, col: str) -> List[str]:
        return [r[col] for r in self.tables.get(table, []) if r.get(col)]

    def source_ip_listed(self, table: str, source_ip: Optional[str] = None) -> Optional[bool]:
        if not source_ip:
            return None
        try:
            ip = ipaddress.ip_address(source_ip)
        except ValueError:
            return None
        for value in self.column(table, "source ip"):
            try:
                if ip in ipaddress.ip_network(value, strict=False):
                    return True
            except ValueError:
                continue
        return False


# ── helpers ────────────────────────────────────────────────────────────

def _lower(text: Optional[str]) -> str:
    return (text or "").lower()


def _in_user_writable_path(text: Optional[str]) -> bool:
    t = _lower(text)
    return any(m in t for m in USER_WRITABLE_MARKERS)


def _basename(path: Optional[str]) -> str:
    return re.split(r"[\\/]", (path or "").strip().strip('"'))[-1].lower()


def _looks_random(name: str) -> bool:
    n = name.strip()
    return bool(RANDOM_HEX.match(n) or GUID.match(n) or (len(n) >= 8 and not VOWEL.search(n)))


def decoded_payloads(command_line: Optional[str]) -> List[str]:
    """Base64 arguments of -e/-enc/-EncodedCommand, decoded (UTF-16LE first, as PowerShell encodes)."""
    out = []
    for arg in ENCODED_ARG.findall(command_line or ""):
        try:
            raw = base64.b64decode(arg + "=" * (-len(arg) % 4), validate=False)
        except (binascii.Error, ValueError):
            continue
        for enc in ("utf-16-le", "utf-8"):
            try:
                text = raw.decode(enc)
            except UnicodeDecodeError:
                continue
            if text.isprintable() or "\n" in text:
                out.append(text)
                break
    return out


def _is_rfc1918(ip: Optional[str]) -> Optional[bool]:
    try:
        addr = ipaddress.ip_address(ip) if ip else None
    except ValueError:
        return None
    return None if addr is None else any(addr in n for n in RFC1918)


@dataclass
class RuleOutcome:
    hard_tp: List[str] = field(default_factory=list)       # "ID: description"
    close_route: List[Tuple[str, Optional[bool]]] = field(default_factory=list)  # (description, verified)
    close_rule_id: str = ""

    def tp(self, rule_id: str, holds: bool, text: str) -> None:
        if holds:
            self.hard_tp.append(f"{rule_id}: {text}")

    def cond(self, text: str, verified: Optional[bool]) -> None:
        self.close_route.append((text, verified))


# ── the baseline ───────────────────────────────────────────────────────

class RuleBaselineB2:
    """Stage 2 replacement for configuration ``rule_baseline_b2``."""

    def __init__(self, inventory: Optional[PlaybookInventory] = None, ip_lookup: Optional[Any] = None):
        # Tables are read directly. IP lookups go through ``ip_lookup``: the same
        # inventory, wrapped by the benchmark's pseudonymizing proxy during replay.
        self.inventory = inventory or PlaybookInventory({})
        self.ip_lookup = ip_lookup or self.inventory

    @classmethod
    def from_playbooks(cls, playbooks_dir: str = "playbooks", ip_lookup: Optional[Any] = None) -> "RuleBaselineB2":
        return cls(PlaybookInventory.from_playbooks(playbooks_dir), ip_lookup=ip_lookup)

    def _column(self, table: str, col: str) -> List[str]:
        return self.inventory.column(table, col)

    def evaluate(self, alert: NormalizedAlert, facts: FactFindingOutput) -> VerdictOutput:
        technique = str(alert.rule_id or "")
        handlers = {
            "T1046": self._t1046, "T1053.005": self._t1053_005, "T1003.001": self._t1003_001,
            "T1055.001": self._t1055_001, "T1059.001": self._t1059_001, "T1071.001": self._t1071_001,
            "T1547.001": self._t1547_001,
        }
        handler = next((h for t, h in handlers.items() if technique == t or technique.startswith(t + ".")), None)
        playbook_id = f"PB-{technique}" if technique else "PB-Default"
        if handler is None:
            return self._verdict(alert, TriageDecision.ESCALATE, ["X-DEFAULT: no B2 rules for this technique"],
                                 playbook_id, "No B2 rule set for this technique; escalated by default.")

        outcome = handler(alert, facts)
        if outcome.hard_tp:
            return self._verdict(alert, TriageDecision.ESCALATE, outcome.hard_tp, playbook_id,
                                 "Hard true-positive rule(s) hold: " + "; ".join(outcome.hard_tp) + ".")
        unverified = [text for text, ok in outcome.close_route if ok is not True]
        if outcome.close_route and not unverified:
            route = [f"{outcome.close_rule_id}: " + "; ".join(t for t, _ in outcome.close_route)]
            return self._verdict(alert, TriageDecision.CLOSE, route, None,
                                 "Every condition of the playbook's Close route is verified: " + route[0] + ".")
        reason = ("Close route not verified: " + "; ".join(unverified)) if unverified else "No Close route."
        return self._verdict(alert, TriageDecision.ESCALATE, [f"DEFAULT-ESCALATE: {reason}"], playbook_id,
                             f"No hard true-positive rule holds, but the alert cannot be closed. {reason}.")

    @staticmethod
    def _verdict(alert: NormalizedAlert, decision: TriageDecision, rules: List[str],
                 playbook_id: Optional[str], reasoning: str) -> VerdictOutput:
        return VerdictOutput(
            alert_id=alert.alert_id,
            decision=decision,
            confidence_score=1.0,  # B2 has no confidence; excluded from threshold analyses
            reasoning=f"[B2 Rule Baseline] {reasoning}",
            recommended_playbook=playbook_id,
            mitre_attack_techniques=[alert.rule_id] if alert.rule_id else [],
            risk_factors=rules,
            verdict_source="rule_b2",
        )

    @staticmethod
    def _parent(alert: NormalizedAlert, facts: FactFindingOutput) -> Optional[str]:
        found = (facts.structured_findings or {}).get("parent_process") or {}
        if found.get("name"):
            return str(found["name"]).lower()
        pc = alert.process_context
        return pc.parent_process.name.lower() if pc and pc.parent_process and pc.parent_process.name else None

    # T1046 ---------------------------------------------------------------
    def _t1046(self, alert: NormalizedAlert, facts: FactFindingOutput) -> RuleOutcome:
        o = RuleOutcome(close_rule_id="N-C1")
        result = (facts.structured_findings or {}).get("scanner_allowlist")
        result = result if isinstance(result, dict) and "error" not in result else {}
        port = alert.network_context.destination_port if alert.network_context else None
        o.tp("N-TP1", result.get("source_allowlisted") is False, "source IP is on no scanner allowlist row")
        o.tp("N-TP2", port in SENSITIVE_PORTS and result.get("port_in_scope") is False,
             f"sensitive port {port} outside the matched allowlist row's ports")
        o.cond("source IP, hostname, window, targets and ports all match one allowlist row",
               result.get("all_conditions_met") is True)
        return o

    # T1053.005 -----------------------------------------------------------
    def _t1053_005(self, alert: NormalizedAlert, facts: FactFindingOutput) -> RuleOutcome:
        # Allowlist facts come from Stage 1 (integrations.task_allowlist), the same
        # evidence the LLM configurations receive (ADR-017).
        o = RuleOutcome(close_rule_id="S-C1")
        task = parse_schtasks(alert)
        action = task["tr"]
        short_name = task_short_name(task["tn"])
        result = (facts.structured_findings or {}).get("task_allowlist")
        result = result if isinstance(result, dict) else {}
        named = result.get("name_allowlisted") is True

        o.tp("S-TP1", _in_user_writable_path(action), "task action is in a user-writable path")
        o.tp("S-TP2", bool(action and (ENCODED_POWERSHELL.search(action) or DOWNLOAD_CRADLE.search(action))),
             "task action is encoded PowerShell or a download cradle")
        o.tp("S-TP3", bool(short_name) and not named
             and any(t in _lower(short_name) for t in IMPERSONATED_TASK_NAMES),
             f"task name '{short_name}' impersonates a system task")
        o.tp("S-TP4", bool(short_name) and _looks_random(short_name), f"task name '{short_name}' looks random")
        o.tp("S-TP5", named and result.get("all_conditions_met") is False,
             f"allowlisted task name '{short_name}' with a different action or schedule")
        o.cond("task name, action and schedule match one allowlist row (Stage 1 check)",
               result.get("all_conditions_met") is True)
        return o

    # T1003.001 -----------------------------------------------------------
    def _t1003_001(self, alert: NormalizedAlert, facts: FactFindingOutput) -> RuleOutcome:
        o = RuleOutcome(close_rule_id="L-C1")
        pc = alert.process_context
        source = (pc.process.executable or pc.process.name) if pc and pc.process else None
        trace = (pc.call_trace if pc else None) or ""
        modules = [_basename(f.split("+")[0]) for f in trace.split("|") if f.strip()]
        stems = [re.sub(r"\.dll$", "", m) for m in modules]
        is_defender = bool(source and DEFENDER_IMAGE.match(source.strip('"')))
        allowlisted = bool(source and (is_defender or any(p.match(source.strip('"')) for p in LSASS_ALLOWLISTED_IMAGES)))
        parent = self._parent(alert, facts)
        everything = " ".join(filter(None, [source, trace, pc.process.command_line if pc and pc.process else None]))

        o.tp("L-TP1", bool(source) and not allowlisted, "memory read by a source that is not allowlisted")
        o.tp("L-TP2", any(m in LSASS_DUMP_MODULES or m.startswith("unknown") for m in modules)
             or (bool(modules) and all(m == "ntdll.dll" for m in modules)),
             "CallTrace has a dump DLL, an unknown module, or only ntdll frames")
        o.tp("L-TP3", bool(source) and not allowlisted and (
            any(b in _basename(source) for b in LSASS_BAD_SOURCES) or _in_user_writable_path(source)),
            "source is a known dumping tool or in a user-writable path")
        o.tp("L-TP4", parent in SHELL_PARENTS, f"parent '{parent}' is a shell")
        o.tp("L-TP5", "mimilib" in _lower(everything) or "sekurlsa" in _lower(everything), "mimilib or sekurlsa present")
        o.cond("source allowlisted at its expected path", allowlisted)
        if not is_defender:
            o.cond("CallTrace limited to the allowlisted WMI/OS modules",
                   bool(stems) and all(s in LSASS_ALLOWED_TRACE_MODULES for s in stems))
        o.cond("parent unknown or not a shell", parent not in SHELL_PARENTS)
        return o

    # T1055.001 -----------------------------------------------------------
    def _t1055_001(self, alert: NormalizedAlert, facts: FactFindingOutput) -> RuleOutcome:
        o = RuleOutcome(close_rule_id="D-C1")
        pc = alert.process_context
        cmd = pc.process.command_line if pc and pc.process else None
        parent = self._parent(alert, facts)
        target = _lower(pc.target_process_name if pc else None)
        appv_documented = any(
            "app-v" in _lower(r.get("fact")) and _lower(r.get("value")) in ("yes", "true")
            for r in self.inventory.tables.get("site_facts_t1055", [])
        )
        dll_paths = [t for t in _tokenize(cmd or "") if t.lower().endswith(".dll")]

        o.tp("D-TP1", parent is not None and (parent in SHELL_PARENTS or parent not in APPV_OR_INSTALLER_PARENTS),
             f"parent '{parent}' is not an App-V or Windows Installer component")
        o.tp("D-TP2", any(_in_user_writable_path(p) for p in dll_paths), "injected DLL is in a user-writable path")
        o.tp("D-TP3", any(t in target for t in PRIVILEGED_TARGETS), f"injection targets privileged process '{target}'")
        o.cond("the playbook documents that the environment uses App-V", appv_documented)
        o.cond("parent is an App-V or Windows Installer component", parent in APPV_OR_INSTALLER_PARENTS)
        o.cond("injected DLL is under C:\\Program Files", bool(dll_paths) and all(PROGRAM_FILES.match(p) for p in dll_paths))
        return o

    # T1059.001 -----------------------------------------------------------
    def _t1059_001(self, alert: NormalizedAlert, facts: FactFindingOutput) -> RuleOutcome:
        o = RuleOutcome(close_rule_id="P-C1")
        pc = alert.process_context
        cmd = pc.process.command_line if pc and pc.process else ""
        payloads = decoded_payloads(cmd)
        texts = [cmd or ""] + payloads
        parent = self._parent(alert, facts)
        tools = {_basename(t) for t in self._column("management_tools", "process")}
        scripts = {normalize_action(s) for s in self._column("known_good_scripts", "decoded command")}

        o.tp("P-TP1", any(DOWNLOAD_CRADLE.search(t) or (INVOKE_EXPRESSION.search(t) and URL.search(t)) for t in texts),
             "payload downloads or contacts a URL")
        o.tp("P-TP2", parent in OFFICE_PARENTS, f"parent '{parent}' is an Office application")
        o.cond("parent is an authorized management tool", parent is not None and parent in tools)
        o.cond("decoded payload equals a known-good script", bool(payloads) and all(normalize_action(p) in scripts for p in payloads))
        return o

    # T1071.001 -----------------------------------------------------------
    def _t1071_001(self, alert: NormalizedAlert, facts: FactFindingOutput) -> RuleOutcome:
        o = RuleOutcome(close_rule_id="H-C1")
        net = alert.network_context
        ua = _lower(net.user_agent if net else None)
        category = _lower(net.suricata_category if net else None)
        o.tp("H-TP1", bool(ua) and (ua in MALWARE_USER_AGENTS or "<|>" in ua), "known malware user agent")
        o.tp("H-TP2", category == TROJAN_CATEGORY, "Suricata category 'A Network Trojan was detected'")
        o.cond("destination IP is internal (RFC 1918)", _is_rfc1918(net.destination_ip if net else None))
        o.cond("source is a listed red-team host",
               self.ip_lookup.source_ip_listed("red_team_hosts", source_ip=net.source_ip if net else None))
        allowed_uas = {_lower(u) for u in self._column("automation_user_agents", "user agent")}
        o.cond("user agent is an authorized automation tool", bool(ua) and ua in allowed_uas)
        return o

    # T1547.001 -----------------------------------------------------------
    def _t1547_001(self, alert: NormalizedAlert, facts: FactFindingOutput) -> RuleOutcome:
        o = RuleOutcome(close_rule_id="R-C1")
        reg = alert.registry_context
        data = reg.data if reg else None
        value_name = (reg.value_name if reg else None) or ""
        pc = alert.process_context
        writer = _basename(pc.process.executable or pc.process.name) if pc and pc.process else None
        products = {_lower(p) for p in self._column("known_products", "value name")}

        o.tp("R-TP1", _in_user_writable_path(data), "Run key value points to a user-writable path")
        o.tp("R-TP2", writer in RUN_KEY_SHELL_WRITERS, f"Run key written by '{writer}'")
        o.tp("R-TP3", bool(value_name) and _looks_random(value_name), f"value name '{value_name}' looks random")
        o.cond("value data under C:\\Program Files", bool(data) and bool(PROGRAM_FILES.match(data.strip())))
        o.cond("writer is an installer", writer in INSTALLER_WRITERS)
        o.cond("value name is a listed known product", bool(value_name) and _lower(value_name) in products)
        return o
