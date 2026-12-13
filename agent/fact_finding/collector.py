"""
Fact-Finding Agent implementation.
Aggregates contextual event logs around an alert without diagnostic bias or
subjective judgment. Where the alert document itself is missing context
(no parent process on Event ID 3/10/13 alerts, no host.name on Suricata
alerts), it enriches via real Elastic queries -- never by guessing.
"""
import logging
from typing import Any, Dict, List, Optional, Tuple

from agent.schemas.triage_schema import SecurityAlert, FactFindingOutput
from agent.security.prompt_guard import PromptGuard

logger = logging.getLogger(__name__)

# Parents that make an alert's context worth flagging as anomalous --
# a scripting/shell interpreter directly ancestoring the flagged process.
ANOMALOUS_PARENTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}


class FactFindingAgent:
    """
    Stage 1 Agent: Gathers and structures raw facts surrounding a security
    alert. Strictly forbidden from rendering verdicts or calculating risk
    scores -- enrichment failures and missing fields are reported as facts
    ("not available"), never silently upgraded into a judgment call.
    """

    def __init__(
        self,
        elastic_client=None,
        enable_enrichment: bool = True,
        include_severity: bool = False,
        prompt_guard: Optional[PromptGuard] = None,
        scanner_allowlist=None,
        task_allowlist=None,
        **_ignored: Any,
    ):
        # NOTE: Stage 1 is deterministic Python (no LLM). The former unused
        # ``ollama_client`` argument is still accepted via **_ignored for
        # backwards compatibility.
        self.elastic_client = elastic_client
        self.enable_enrichment = enable_enrichment
        self.include_severity = include_severity
        self.prompt_guard = prompt_guard or PromptGuard()
        # integrations.scanner_allowlist.ScannerAllowlist (possibly behind the benchmark's
        # pseudonymizing proxy); checks T1046 scans against the playbook allowlist.
        self.scanner_allowlist = scanner_allowlist
        # integrations.task_allowlist.TaskAllowlist: PB-T1053.005 Step 6 as facts (ADR-017).
        self.task_allowlist = task_allowlist
        self.enrichment_injections: List[str] = []
        # Host name after enrichment, kept for the agentic investigator.
        self.last_resolved_host: Optional[str] = None

    def process(self, alert: SecurityAlert) -> FactFindingOutput:
        logger.info(f"[Fact-Finding Stage] Gathering facts for alert: {alert.alert_id} (Enrichment: {self.enable_enrichment})")

        host_name = alert.host_name
        parent_process: Optional[Dict[str, Any]] = None
        evidence: List[str] = [f"Rule: {alert.rule_id}"]
        if self.include_severity:
            evidence.append(f"Severity: {alert.severity}")
        self.enrichment_injections = []
        structured: Dict[str, Any] = {}

        if self.enable_enrichment:
            if alert.telemetry_source == "sysmon" and alert.process_context:
                parent_process, note = self._resolve_parent_process(alert)
                evidence.append(note)
                if parent_process:
                    parent_process = {
                        k: self._clean(v, f"enrichment.parent_process.{k}") if isinstance(v, str) else v
                        for k, v in parent_process.items()
                    }

            if alert.telemetry_source == "suricata" and not host_name:
                host_name, note = self._resolve_host(alert)
                evidence.append(note)
                host_name = self._clean(host_name, "enrichment.host_name")

            allowlist_note, allowlist_result = self._check_scanner_allowlist(alert)
            if allowlist_note:
                evidence.append(allowlist_note)
                structured["scanner_allowlist"] = allowlist_result
            task_note, task_result = self._check_task_allowlist(alert)
            if task_note:
                evidence.append(task_note)
                structured["task_allowlist"] = task_result
            structured["parent_process"] = parent_process

            if self.enrichment_injections:
                evidence.append(
                    "Adversarial Prompt Injection Detected in Elastic enrichment data: "
                    + ", ".join(sorted(set(self.enrichment_injections)))
                )
        else:
            evidence.append("Stage 1 Enrichment disabled (Ablation mode: raw alert only).")

        self.last_resolved_host = host_name
        processes = self._collect_process_names(alert, parent_process)
        network_calls = self._collect_network_connections(alert)

        summary = (
            f"Alert '{alert.rule_name}' ({alert.rule_id}) triggered on host "
            f"'{host_name or 'UNKNOWN'}'. "
            f"User: {alert.user_name or 'not captured in this telemetry'}."
        )

        return FactFindingOutput(
            alert_id=alert.alert_id,
            summary_of_events=summary,
            associated_processes=processes,
            network_connections=network_calls,
            user_context=f"User: {alert.user_name or 'None'} on Host: {host_name or 'None'}",
            timeline=[
                {"timestamp": alert.timestamp, "event": f"Triggered rule {alert.rule_id} ({alert.rule_name})"}
            ],
            has_anomalous_parent_process=bool(
                parent_process and parent_process.get("name") in ANOMALOUS_PARENTS
            ),
            evidence_extracted=evidence,
            structured_findings=structured,
        )

    # ── Enrichment helpers ──────────────────────────────────────────────

    def _clean(self, value: Optional[str], label: str) -> Optional[str]:
        """Sanitizes a value fetched from Elastic (attacker-influenced) before it reaches the prompt."""
        if not value:
            return value
        clean, hits = self.prompt_guard.sanitize_text(value)
        if hits:
            self.enrichment_injections.extend(f"{label}:{h}" for h in hits)
        return clean

    def _check_scanner_allowlist(self, alert: SecurityAlert) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        """
        Playbook PB-T1046 Step 4 as facts: for a network-scan alert, report each
        allowlist condition separately. Only T1046 alerts, since the allowlist
        describes authorized scanning, not other network activity.
        Returns (evidence note, structured result); the result is None when the
        check could not run and {"error": ...} when it failed.
        """
        net = alert.network_context
        if not self.scanner_allowlist or not str(alert.rule_id or "").startswith("T1046"):
            return None, None
        if not net or not net.source_ip:
            return "Authorized-scanner check (PB-T1046 allowlist): not possible, the alert carries no source IP.", None
        from integrations.scanner_allowlist import format_allowlist_evidence
        try:
            result = self.scanner_allowlist.evaluate(
                source_ip=net.source_ip,
                destination_ip=net.destination_ip,
                destination_port=net.destination_port,
                timestamp=alert.timestamp,
            )
        except Exception as e:  # enrichment must never break the pipeline
            logger.warning(f"Scanner allowlist check failed: {e}")
            return ("Authorized-scanner check (PB-T1046 allowlist): check failed (no result, not 'unauthorized').",
                    {"error": str(e)})
        return format_allowlist_evidence(result), result

    def _check_task_allowlist(self, alert: SecurityAlert) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        """
        Playbook PB-T1053.005 Step 6 as facts: for a scheduled-task alert, report
        whether the task name is allowlisted and whether action and schedule match
        that row. The verdict prompt never contains the Step 6 table (ADR-017).
        """
        if not self.task_allowlist or not str(alert.rule_id or "").startswith("T1053.005"):
            return None, None
        from integrations.task_allowlist import format_task_allowlist_evidence, parse_schtasks
        task = parse_schtasks(alert)
        result = self.task_allowlist.evaluate(task["tn"], task["tr"], task["sc"])
        if result.get("task_name"):
            result["task_name"] = self._clean(result["task_name"], "enrichment.task_name")
        return format_task_allowlist_evidence(result), result

    def _resolve_parent_process(self, alert: SecurityAlert) -> Tuple[Optional[Dict[str, Any]], str]:
        """
        Returns (parent_process_dict_or_None, evidence_note). Prefers the
        parent process already inline on the alert (Event ID 1 alerts
        carry it); otherwise correlates via Elastic to the process's own
        Event ID 1 record (Event ID 3/10/13 alerts never carry parent
        info inline -- see docs/alert-schema-audit.md, Bug 5).
        """
        pc = alert.process_context
        if pc.parent_process and pc.parent_process.name:
            return (
                {
                    "name": pc.parent_process.name,
                    "executable": pc.parent_process.executable,
                    "command_line": pc.parent_process.command_line,
                    "pid": pc.parent_process.pid,
                },
                "Parent process present inline on the alert (Event ID 1).",
            )

        if not self.elastic_client:
            return None, "No parent process inline and no Elastic client configured for enrichment."

        entity_id = (alert.raw_event.get("process") or {}).get("entity_id") if isinstance(alert.raw_event, dict) else None
        pid = pc.process.pid if pc.process else None

        parent = self.elastic_client.get_process_creation_context(
            entity_id=entity_id,
            pid=pid,
            host_name=alert.host_name,
            timestamp=alert.timestamp,
        )
        if parent:
            return parent, "Parent process resolved via Elastic Event ID 1 correlation."
        return None, "Parent process not found via Elastic correlation (no exception raised)."

    def _resolve_host(self, alert: SecurityAlert) -> Tuple[Optional[str], str]:
        """
        Returns (host_name_or_None, evidence_note). Suricata alerts carry
        only IPs, no host.name -- resolve it from any endpoint telemetry
        that has seen the same IP (docs/alert-schema-audit.md, Bug 4).
        """
        if not self.elastic_client:
            return None, "No host.name on alert and no Elastic client configured for resolution."

        net = alert.network_context
        candidate_ip = (net.source_ip or net.destination_ip) if net else None
        if not candidate_ip:
            return None, "No source/destination IP available to resolve a host from."

        host_name = self.elastic_client.resolve_host_from_ip(candidate_ip)
        if host_name:
            return host_name, f"Host resolved from IP {candidate_ip} via Elastic."
        return None, f"Host could not be resolved from IP {candidate_ip} (no exception raised)."

    # ── Plain aggregation helpers ────────────────────────────────────────

    @staticmethod
    def _collect_process_names(alert: SecurityAlert, parent_process: Optional[Dict[str, Any]]) -> List[str]:
        names: List[str] = []
        pc = alert.process_context
        if pc and pc.process and pc.process.name:
            names.append(pc.process.name)
        if parent_process and parent_process.get("name"):
            names.append(parent_process["name"])
        # Backwards compatibility fallback for legacy test mocks using raw_event["process_name"]
        if not names and isinstance(alert.raw_event, dict) and "process_name" in alert.raw_event:
            names.append(alert.raw_event["process_name"])
        return list(dict.fromkeys(names))  # de-dupe, keep order

    @staticmethod
    def _collect_network_connections(alert: SecurityAlert) -> List[str]:
        net = alert.network_context
        if not net or not net.destination_ip:
            return []
        return [f"{net.destination_ip}:{net.destination_port}"]
