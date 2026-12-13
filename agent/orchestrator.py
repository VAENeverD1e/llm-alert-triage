"""
Orchestrator Module.
Coordinates the two-stage triage pipeline:
Stage 1: Fact-Finding (Event Aggregation) -> Stage 2: Verdict (Escalate/Close)
"""
import time
import logging
from typing import Optional, Dict, Any

from agent.schemas.triage_schema import (
    NormalizedAlert,
    SecurityAlert,
    FactFindingOutput,
    VerdictOutput,
    TriagePipelineResult,
    TriageDecision
)
from agent.security.prompt_guard import PromptGuard, PromptGuardResult
from agent.fact_finding.collector import FactFindingAgent
from agent.fact_finding.agentic import AgenticFactFindingAgent
from agent.verdict.evaluator import VerdictAgent

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("TriageOrchestrator")


class TriageOrchestrator:
    """
    Two-Stage Pipeline Orchestrator for Security Alert Triage.
    """

    def __init__(
        self,
        elastic_client: Optional[Any] = None,
        playbook_retriever: Optional[Any] = None,
        ollama_client: Optional[Any] = None,
        discord_forwarder: Optional[Any] = None,
        prompt_guard: Optional[PromptGuard] = None,
        enable_enrichment: bool = True,
        include_severity: bool = False,
        confidence_threshold_escalate: float = 0.70,
        confidence_threshold_close: float = 0.85,
        temperature: float = 0.1,
        fact_finding_mode: str = "deterministic",
        max_investigation_steps: int = 5,
        seed: Optional[int] = None,
        scanner_allowlist: Optional[Any] = None,
        rule_baseline: Optional[Any] = None,
        task_allowlist: Optional[Any] = None,
    ):
        self.elastic_client = elastic_client
        self.playbook_retriever = playbook_retriever
        self.ollama_client = ollama_client
        self.prompt_guard = prompt_guard or PromptGuard()
        self.enable_enrichment = enable_enrichment
        self.include_severity = include_severity
        self.fact_finder = FactFindingAgent(
            elastic_client=elastic_client,
            enable_enrichment=enable_enrichment,
            include_severity=include_severity,
            prompt_guard=self.prompt_guard,
            scanner_allowlist=scanner_allowlist,
            task_allowlist=task_allowlist,
        )
        self.fact_finding_mode = "deterministic"
        if fact_finding_mode == "agentic":
            if not enable_enrichment:
                logger.warning("fact_finding_mode=agentic ignored: enrichment is disabled (ablation mode).")
            elif not (ollama_client and elastic_client):
                logger.warning("fact_finding_mode=agentic needs both an LLM and an Elastic client; using deterministic.")
            else:
                self.fact_finder = AgenticFactFindingAgent(
                    llm_client=ollama_client,
                    elastic_client=elastic_client,
                    baseline=self.fact_finder,
                    prompt_guard=self.prompt_guard,
                    max_steps=max_investigation_steps,
                    temperature=temperature,
                    seed=seed,
                )
                self.fact_finding_mode = "agentic"
        elif fact_finding_mode != "deterministic":
            raise ValueError(f"Unknown fact_finding_mode: {fact_finding_mode!r}")
        self.verdict_agent = VerdictAgent(
            playbook_retriever=playbook_retriever,
            ollama_client=ollama_client,
            prompt_guard=self.prompt_guard,
            include_severity=include_severity,
            confidence_threshold_escalate=confidence_threshold_escalate,
            confidence_threshold_close=confidence_threshold_close,
            temperature=temperature,
            rule_baseline=rule_baseline,
        )
        self.discord_forwarder = discord_forwarder

    @classmethod
    def create_default(
        cls,
        use_ollama: bool = True,
        use_rag: bool = True,
        model_name: str = "llama3:8b",
        playbooks_dir: str = "./playbooks",
        elastic_client: Optional[Any] = None,
        elastic_url: Optional[str] = None,
        elastic_api_key: Optional[str] = None,
        elastic_verify_ssl: bool = True,
        discord_forwarder: Optional[Any] = None,
        discord_webhook_url: Optional[str] = None,
        enable_enrichment: bool = True,
        include_severity: bool = False,
        confidence_threshold_escalate: float = 0.70,
        confidence_threshold_close: float = 0.85,
        ollama_host: Optional[str] = None,
        ollama_timeout: Optional[float] = None,
        temperature: float = 0.1,
        seed: Optional[int] = 42,
        fact_finding_mode: str = "deterministic",
        max_investigation_steps: int = 5,
        scanner_allowlist: Optional[Any] = None,
        load_scanner_allowlist: bool = True,
        use_rule_baseline_b2: bool = False,
        rule_baseline_ip_lookup: Optional[Any] = None,
        load_task_allowlist: bool = True,
    ) -> "TriageOrchestrator":
        """
        Factory method to instantiate a fully configured orchestrator with local RAG, Ollama client,
        real Elasticsearch client for enrichment, and optional Discord webhook notification forwarder.
        """
        from integrations.playbook_retriever import PlaybookRetriever
        from integrations.ollama_client import OllamaClient
        from integrations.elastic_client import ElasticClient
        from notification.discord_forwarder import DiscordForwarder

        retriever = PlaybookRetriever(playbooks_dir=playbooks_dir) if use_rag else None
        llm = None
        if use_ollama:
            llm_kwargs: Dict[str, Any] = {"model_name": model_name, "seed": seed}
            if ollama_host:
                llm_kwargs["base_url"] = ollama_host
            if ollama_timeout:
                llm_kwargs["timeout"] = ollama_timeout
            llm = OllamaClient(**llm_kwargs)
        
        es_client = elastic_client
        if es_client is None and elastic_url:
            es_client = ElasticClient(
                host=elastic_url,
                api_key=elastic_api_key or "",
                verify_ssl=elastic_verify_ssl,
            )

        if scanner_allowlist is None and load_scanner_allowlist and enable_enrichment:
            from integrations.scanner_allowlist import ScannerAllowlist
            import os
            scanner_allowlist = ScannerAllowlist.from_playbook(
                os.path.join(playbooks_dir, "PB-T1046-network-scan.md"), host_resolver=es_client
            )

        task_allowlist = None
        if load_task_allowlist and enable_enrichment:
            from integrations.task_allowlist import TaskAllowlist
            import os
            task_allowlist = TaskAllowlist.from_playbook(os.path.join(playbooks_dir, "PB-T1053.005-scheduled-task.md"))

        rule_baseline = None
        if use_rule_baseline_b2:
            from agent.verdict.rule_baseline import RuleBaselineB2
            rule_baseline = RuleBaselineB2.from_playbooks(playbooks_dir, ip_lookup=rule_baseline_ip_lookup)

        forwarder = discord_forwarder
        if forwarder is None and discord_webhook_url:
            forwarder = DiscordForwarder(webhook_url=discord_webhook_url)

        return cls(
            elastic_client=es_client,
            playbook_retriever=retriever,
            ollama_client=llm,
            discord_forwarder=forwarder,
            enable_enrichment=enable_enrichment,
            include_severity=include_severity,
            confidence_threshold_escalate=confidence_threshold_escalate,
            confidence_threshold_close=confidence_threshold_close,
            temperature=temperature,
            fact_finding_mode=fact_finding_mode,
            max_investigation_steps=max_investigation_steps,
            seed=seed,
            scanner_allowlist=scanner_allowlist,
            rule_baseline=rule_baseline,
            task_allowlist=task_allowlist,
        )

    def run_pipeline(self, alert_data: Dict[str, Any]) -> TriagePipelineResult:
        """
        Executes end-to-end triage pipeline for an incoming alert dict.
        """
        start_time = time.time()
        logger.info(f"--- Starting Triage Pipeline for Alert {alert_data.get('alert_id')} ---")

        alert: Optional[NormalizedAlert] = None
        try:
            # Parse alert
            if "_source" in alert_data or "kibana.alert.uuid" in alert_data or (
                "fields" in alert_data and "alert_id" not in alert_data
            ):
                raw_alert = NormalizedAlert.from_raw_alert(alert_data)
            else:
                raw_alert = SecurityAlert(**alert_data)

            # Defense-in-Depth: Sanitize untrusted alert telemetry before ANY stage processing
            guard_res: PromptGuardResult = self.prompt_guard.sanitize_alert(raw_alert)
            alert = guard_res.sanitized_alert if guard_res.sanitized_alert else raw_alert

            # Stage 1: Fact-Finding (executed on sanitized telemetry)
            facts: FactFindingOutput = self.fact_finder.process(alert)
            if guard_res.is_injected:
                evidence_msg = (
                    f"Adversarial Prompt Injection Detected in telemetry ({', '.join(guard_res.redacted_fields)}): "
                    f"{', '.join(guard_res.detected_patterns)}"
                )
                if evidence_msg not in facts.evidence_extracted:
                    facts.evidence_extracted.append(evidence_msg)

            # Stage 2: Verdict
            verdict: VerdictOutput = self.verdict_agent.process(alert, facts)

        except Exception as e:
            logger.error(f"Error executing triage pipeline: {e}. Falling back to default Escalate.")
            if alert is None:
                # Parsing itself failed: keep a minimal envelope so the result is still reportable.
                alert = NormalizedAlert(
                    alert_id=str(alert_data.get("alert_id") or alert_data.get("_id") or "UNPARSEABLE"),
                    rule_name="UNPARSEABLE_ALERT",
                )
            facts = FactFindingOutput(
                alert_id=alert.alert_id,
                summary_of_events=f"Pipeline error encountered: {str(e)}",
                user_context=f"User: {alert.user_name}"
            )
            # Operationally safe default (Escalate), but explicitly flagged so that
            # benchmarks can separate pipeline failures from model decisions.
            verdict = VerdictOutput(
                alert_id=alert.alert_id,
                decision=TriageDecision.ESCALATE,
                confidence_score=0.5,
                reasoning=f"Pipeline error fallback trigger: {str(e)}",
                risk_factors=["Pipeline Execution Failure"],
                verdict_source="error_fallback",
            )

        elapsed_ms = (time.time() - start_time) * 1000.0

        result = TriagePipelineResult(
            alert=alert,
            fact_finding=facts,
            verdict=verdict,
            processing_time_ms=elapsed_ms
        )

        # Notify via Discord if configured
        if self.discord_forwarder:
            try:
                self.discord_forwarder.send_triage_result(result)
            except Exception as notify_err:
                logger.warning(f"Failed to forward alert to Discord: {notify_err}")

        logger.info(
            f"--- Pipeline Finished ({elapsed_ms:.1f}ms) | Decision: {verdict.decision.value} "
            f"(Confidence: {verdict.confidence_score:.2f}) ---"
        )
        return result


if __name__ == "__main__":
    # Test script execution
    sample_alert = {
        "alert_id": "ALT-9999",
        "rule_id": "T1059.001",
        "rule_name": "PowerShell Script Execution with Encoded Command",
        "severity": "high",
        "timestamp": "2026-09-03T12:00:00Z",
        "host_name": "WORKSTATION-01",
        "user_name": "jdoe",
        "raw_event": {"process_name": "powershell.exe", "command_line": "powershell -Enc ..."}
    }

    orchestrator = TriageOrchestrator()
    res = orchestrator.run_pipeline(sample_alert)
    print(res.model_dump_json(indent=2))
