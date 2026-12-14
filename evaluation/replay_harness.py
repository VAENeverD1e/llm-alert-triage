"""
Replay Harness.
Automated benchmark and evaluation test harness replaying attack and benign scenarios
against the triage pipeline, capturing verdicts, reasoning, confidence, and metrics.
"""
import os
import sys
import json
import csv
import time
import logging
import argparse
import re
from copy import deepcopy
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from agent.orchestrator import TriageOrchestrator
from evaluation.metrics import MetricsCalculator
from evaluation.pseudonymized_elastic import PseudonymizedElasticClient

FACT_FINDING_MODES = ("deterministic", "agentic")

# The ablation matrix. Each configuration is stored in its own file
# (ablation_<config_id>.json) so configurations can be run one at a time,
# resumed after a crash, and merged into one summary afterwards.
ABLATION_CONFIGS: List[Dict[str, Any]] = [
    # The rule heuristic's only label-free signal is the anomalous parent process, which comes
    # from Stage 1 enrichment; without it the baseline closes every alert (P=R=F1=0).
    {"config_id": "heuristic_baseline", "label": "Heuristic Baseline (Stage 1 Enrich)",
     "mode": "heuristic", "enable_enrichment": True, "single_run": True},  # deterministic: 1 run is enough
    {"config_id": "llm_zero_shot", "label": "LLM Zero-Shot (No RAG, No Enrich)",
     "mode": "llm_no_rag", "enable_enrichment": False},
    {"config_id": "llm_enrich_only", "label": "LLM + Stage 1 Enrich",
     "mode": "llm_no_rag", "enable_enrichment": True},
    {"config_id": "llm_rag_only", "label": "LLM + RAG Playbooks (No Enrich)",
     "mode": "llm_rag", "enable_enrichment": False},
    {"config_id": "full_pipeline", "label": "Full Pipeline (Enrich + RAG)",
     "mode": "llm_rag", "enable_enrichment": True},
    {"config_id": "full_pipeline_agentic", "label": "Full Pipeline + Agentic Stage 1",
     "mode": "llm_rag", "enable_enrichment": True, "fact_finding_mode": "agentic", "optional": True},
    # B2 (ADR-016, docs/baseline-b2.md): playbook rules on the same deterministic Stage 1
    # evidence as full_pipeline. Optional so result folders from before ADR-016 still merge.
    {"config_id": "rule_baseline_b2", "label": "B2 Rule Baseline (Stage 1 Enrich)",
     "mode": "rule_b2", "enable_enrichment": True, "single_run": True, "optional": True},
    # ADR-020: C3 with the Stage 2 prompt as it was before the criteria rule (the ablation of that rule).
    {"config_id": "full_pipeline_no_rule", "label": "Full Pipeline, prompt without criteria rule",
     "mode": "llm_rag", "enable_enrichment": True, "criteria_rule": False, "optional": True},
    {"config_id": "full_pipeline_agentic_no_rule", "label": "Full Pipeline + Agentic Stage 1, prompt without criteria rule",
     "mode": "llm_rag", "enable_enrichment": True, "fact_finding_mode": "agentic", "criteria_rule": False,
     "optional": True},
]
ABLATION_CONFIG_IDS = [c["config_id"] for c in ABLATION_CONFIGS]

# Settings that must match for a run to be resumed or for configurations to share one table.
_RESUME_KEYS = ("mode", "model_name", "enable_enrichment", "include_severity", "sanitize_label_leakage",
                "fact_finding_mode", "max_investigation_steps", "ground_truth_sha256", "split", "seed_base",
                "align_flat_fields", "criteria_rule")
_SHARED_KEYS = ("model_name", "include_severity", "sanitize_label_leakage", "ground_truth_sha256", "split")
SPLITS = ("dev", "holdout")


def _guard_holdout(ground_truth_path: str, split: Optional[str]) -> None:
    """The holdout set may only be scored once the pipeline is frozen (FREEZE_COMMIT set)."""
    touches_holdout = split == "holdout" or "holdout" in os.path.basename(ground_truth_path or "").lower()
    if touches_holdout and not os.getenv("FREEZE_COMMIT", "").strip():
        raise RuntimeError(
            "Refusing to evaluate the holdout set: FREEZE_COMMIT is empty. Set it to the commit hash "
            "the pipeline was frozen at (P5) before scoring holdout."
        )


def _sha256_of(path: str) -> Optional[str]:
    import hashlib
    if not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _write_json_atomic(path: str, data: Dict[str, Any]) -> None:
    """Write to a temp file and rename, so a crash mid-write never corrupts saved progress."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


# Name of the lab's detection rule per (technique, telemetry source), as the raw
# Kibana attack alerts in data/ground_truth.jsonl carry it. A real rule stamps the
# same name on every alert it raises, benign or not (ADR-015).
_LAB_RULE_NAMES = {
    ("T1003.001", "sysmon"): "LSASS Memory Access",
    ("T1046", "suricata"): "Network Service Discovery (Suricata)",
    ("T1053.005", "sysmon"): "Suspicious Scheduled Task Creation",
    ("T1055.001", "sysmon"): "DLL Injection via CreateRemoteThread",
    ("T1059.001", "sysmon"): "Encoded PowerShell Execution Detection",
    ("T1071.001", "suricata"): "Malicious HTTP User Agent (C2 Beaconing)",
    ("T1071.001", "sysmon"): "Suspicious Script-Based Outbound Network Connection",
    ("T1547.001", "sysmon"): "Registry Run Key Persistence",
}

_FALLBACK_PREFIX = re.compile(r"^\[LLM fallback: (.*?)\] ", re.S)


def _per_alert_decisions(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    The per-alert outcome of one run, kept for every run of a multi-run file:
    the decision, the verdict's reasoning and risk factors, the Stage 1 evidence
    the verdict stage received, and the agentic investigation trace (ADR-018).
    """
    decisions = []
    for r in results:
        m = _FALLBACK_PREFIX.match(r.get("reasoning") or "")
        decisions.append({
            "alert_id": r.get("alert_id"),
            "technique_id": r.get("technique_id"),
            "scenario_type": r.get("scenario_type"),
            "rule_would_fire": r.get("rule_would_fire", True),
            "expected": r.get("expected"),
            "actual": r.get("actual"),
            "confidence": r.get("confidence"),
            "verdict_source": r.get("verdict_source"),
            "fallback_reason": m.group(1) if m else None,
            "reasoning": r.get("reasoning"),
            "risk_factors": r.get("risk_factors") or [],
            "evidence_extracted": r.get("evidence_extracted") or [],
            "investigation_trace": r.get("investigation_trace") or [],
        })
    return decisions


def _run_provenance(model_name: str, ollama_base_url: Optional[str] = None) -> Dict[str, Any]:
    """Commit, model digest, runtime version and hardware of the machine running the benchmark."""
    import platform
    import subprocess

    def sh(*cmd: str) -> Optional[str]:
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            return (out.stdout.strip() or None) if out.returncode == 0 else None
        except Exception:
            return None

    prov: Dict[str, Any] = {
        "git_commit": sh("git", "rev-parse", "HEAD"),
        "git_dirty": bool(sh("git", "status", "--porcelain", "--untracked-files=no")),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu": platform.processor() or None,
        "gpu": sh("nvidia-smi", "--query-gpu=name,memory.total,driver_version", "--format=csv,noheader"),
        "ollama_version": None,
        "model_digest": None,
        "model_details": None,
    }
    if platform.system() == "Windows":
        def cim(expr: str) -> Optional[str]:
            return sh("powershell", "-NoProfile", "-Command", expr)
        prov["cpu"] = cim("(Get-CimInstance Win32_Processor).Name") or prov["cpu"]
        prov["gpu"] = prov["gpu"] or cim("(Get-CimInstance Win32_VideoController).Name -join '; '")
        prov["ram_gb"] = cim("[math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB,1)")
    if not ollama_base_url:
        return prov
    base = ollama_base_url.rstrip("/")
    try:
        import requests
        prov["ollama_version"] = requests.get(f"{base}/api/version", timeout=5).json().get("version")
        for m in requests.get(f"{base}/api/tags", timeout=5).json().get("models", []):
            if m.get("name") == model_name or m.get("model") == model_name:
                prov["model_digest"] = m.get("digest")
                prov["model_details"] = m.get("details")
    except Exception:
        pass
    return prov


def _md_separator(n: int) -> str:
    return "|" + "|".join(["---"] * n) + "|"

logger = logging.getLogger("ReplayHarness")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")


class ReplayHarness:
    """
    Automated test harness replaying attack and benign scenarios against the triage pipeline.
    Supports multi-mode evaluation: Heuristic baseline, LLM (No-RAG), and LLM + RAG Playbooks.
    """

    def __init__(
        self,
        orchestrator: Optional[TriageOrchestrator] = None,
        mode: str = "heuristic",
        model_name: str = "llama3:8b",
        enable_enrichment: bool = True,
        include_severity: bool = False,
        elastic_url: Optional[str] = None,
        elastic_api_key: Optional[str] = None,
        elastic_verify_ssl: Optional[bool] = None,
        sanitize_label_leakage: bool = True,
        results_dir: str = "evaluation/results",
        fact_finding_mode: str = "deterministic",
        max_investigation_steps: int = 5,
        seed: Optional[int] = 42,
        align_flat_fields: bool = False,
    ):
        if fact_finding_mode not in FACT_FINDING_MODES:
            raise ValueError(f"fact_finding_mode must be one of {FACT_FINDING_MODES}")
        self.mode = mode
        self.fact_finding_mode = fact_finding_mode
        self.max_investigation_steps = max_investigation_steps
        self.model_name = model_name
        self.enable_enrichment = enable_enrichment
        self.include_severity = include_severity
        self.elastic_url = elastic_url or os.getenv("ELASTIC_URL")
        self.elastic_api_key = elastic_api_key or os.getenv("ELASTIC_API_KEY")
        if elastic_verify_ssl is None:
            elastic_verify_ssl = os.getenv("ELASTIC_VERIFY_SSL", "true").lower() in (
                "true", "1", "yes"
            )
        self.elastic_verify_ssl = elastic_verify_ssl
        self.sanitize_label_leakage = sanitize_label_leakage
        self.align_flat_fields = align_flat_fields
        self.results_dir = results_dir
        os.makedirs(self.results_dir, exist_ok=True)

        # Enrichment must query Elastic with the REAL identities even though the
        # benchmark alert (and therefore the LLM) only sees pseudonyms.
        self.elastic_proxy: Optional[PseudonymizedElasticClient] = None
        inner_elastic = None
        if self.elastic_url:
            from integrations.elastic_client import ElasticClient
            inner_elastic = ElasticClient(
                host=self.elastic_url,
                api_key=self.elastic_api_key or "",
                verify_ssl=self.elastic_verify_ssl,
            )
            # Identities and lab artifacts that only the enrichment results contain get
            # the same treatment as those in the alert (ADR-019).
            self.elastic_proxy = PseudonymizedElasticClient(
                inner_elastic,
                register_unknown=True,
                scrub=self._scrub_lab_artifacts,
                keep_user=self._is_generic_account,
            )

        # The T1046 allowlist is checked on real IPs (and the real hostname via the
        # unproxied client); the proxy translates the alert's pseudonymized IPs back.
        from integrations.scanner_allowlist import ScannerAllowlist
        allowlist = ScannerAllowlist.from_playbook(
            os.path.join("playbooks", "PB-T1046-network-scan.md"), host_resolver=inner_elastic
        )
        self.allowlist_proxy: Optional[PseudonymizedElasticClient] = (
            PseudonymizedElasticClient(allowlist) if allowlist else None
        )
        # B2 compares the alert's source IP with playbook host lists the same way.
        self.inventory_proxy: Optional[PseudonymizedElasticClient] = None
        if mode == "rule_b2":
            from agent.verdict.rule_baseline import PlaybookInventory
            self.inventory_proxy = PseudonymizedElasticClient(PlaybookInventory.from_playbooks("playbooks"))

        if orchestrator is not None:
            self.orchestrator = orchestrator
        else:
            self.orchestrator = self._init_orchestrator(
                mode=mode,
                model_name=model_name,
                enable_enrichment=enable_enrichment,
                include_severity=include_severity,
                elastic_client=self.elastic_proxy,
                fact_finding_mode=fact_finding_mode,
                max_investigation_steps=max_investigation_steps,
                scanner_allowlist=self.allowlist_proxy,
                seed=seed,
                rule_baseline_ip_lookup=self.inventory_proxy,
            )

    @property
    def mode_label(self) -> str:
        """Mode name used in reports; agentic runs never overwrite deterministic ones."""
        effective = getattr(self.orchestrator, "fact_finding_mode", self.fact_finding_mode)
        return f"{self.mode}_agentic" if effective == "agentic" else self.mode

    @classmethod
    def _init_orchestrator(
        cls,
        mode: str,
        model_name: str,
        enable_enrichment: bool = True,
        include_severity: bool = False,
        elastic_client: Optional[Any] = None,
        fact_finding_mode: str = "deterministic",
        max_investigation_steps: int = 5,
        scanner_allowlist: Optional[Any] = None,
        seed: Optional[int] = 42,
        rule_baseline_ip_lookup: Optional[Any] = None,
    ) -> TriageOrchestrator:
        """Instantiates the appropriate orchestrator configuration for the chosen mode."""
        if mode not in ("heuristic", "llm_no_rag", "llm_rag", "rule_b2"):
            logger.warning(f"Unknown mode '{mode}'; defaulting to heuristic baseline.")
            mode = "heuristic"
        if mode in ("heuristic", "rule_b2") and fact_finding_mode == "agentic":
            logger.warning(f"{mode} has no LLM, so agentic fact-finding cannot run; using deterministic.")
            fact_finding_mode = "deterministic"
        return TriageOrchestrator.create_default(
            use_ollama=mode not in ("heuristic", "rule_b2"),  # heuristic / B2 = no LLM
            use_rag=mode not in ("llm_no_rag", "rule_b2"),     # llm_no_rag = LLM without playbook grounding
            use_rule_baseline_b2=mode == "rule_b2",
            rule_baseline_ip_lookup=rule_baseline_ip_lookup,
            model_name=model_name,
            enable_enrichment=enable_enrichment,
            include_severity=include_severity,
            elastic_client=elastic_client,
            fact_finding_mode=fact_finding_mode,
            max_investigation_steps=max_investigation_steps,
            scanner_allowlist=scanner_allowlist,
            load_scanner_allowlist=False,  # only the harness' proxied allowlist, never raw IPs
            seed=seed,
        )

    @classmethod
    def create_for_mode(
        cls,
        mode: str = "heuristic",
        model_name: str = "llama3:8b",
        enable_enrichment: bool = True,
        include_severity: bool = False,
        elastic_url: Optional[str] = None,
        elastic_api_key: Optional[str] = None,
        elastic_verify_ssl: Optional[bool] = None,
        sanitize_label_leakage: bool = True,
        results_dir: str = "evaluation/results",
        fact_finding_mode: str = "deterministic",
        max_investigation_steps: int = 5,
        seed: Optional[int] = 42,
        align_flat_fields: bool = False,
    ) -> "ReplayHarness":
        """Factory helper to create a harness for a specific evaluation mode."""
        return cls(
            fact_finding_mode=fact_finding_mode,
            max_investigation_steps=max_investigation_steps,
            mode=mode,
            model_name=model_name,
            enable_enrichment=enable_enrichment,
            include_severity=include_severity,
            elastic_url=elastic_url,
            elastic_api_key=elastic_api_key,
            elastic_verify_ssl=elastic_verify_ssl,
            sanitize_label_leakage=sanitize_label_leakage,
            results_dir=results_dir,
            seed=seed,
            align_flat_fields=align_flat_fields,
        )

    def run_ground_truth_eval(
        self,
        ground_truth_path: str = "data/ground_truth.jsonl",
        save_results: bool = True,
        split: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Loads ground truth scenarios and records pipeline decision outputs against expected labels.
        Returns a dictionary containing evaluation results, metrics, and execution metadata.
        ``split`` keeps only ground-truth rows whose ``split`` field equals it (dev/holdout).
        """
        if split is not None and split not in SPLITS:
            raise ValueError(f"split must be one of {SPLITS}")
        _guard_holdout(ground_truth_path, split)
        results: List[Dict[str, Any]] = []
        skipped_other_split = 0
        logger.info(f"[{self.mode_label.upper()}] Loading evaluation dataset from {ground_truth_path}...")

        if not os.path.exists(ground_truth_path):
            logger.warning(f"Ground truth file not found at {ground_truth_path}. Returning empty report.")
            return {
                "mode": self.mode_label,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "metrics": MetricsCalculator.calculate_metrics([]),
                "results": []
            }

        with open(ground_truth_path, "r", encoding="utf-8") as f:
            for line_no, line in enumerate(f, start=1):
                raw_line = line.strip()
                if not raw_line:
                    continue
                item = json.loads(raw_line)
                if split is not None and item.get("split") != split:
                    skipped_other_split += 1
                    continue

                alert_data = None
                file_path = item.get("file_path")
                if file_path and os.path.exists(file_path):
                    with open(file_path, "r", encoding="utf-8") as af:
                        alert_data = json.load(af)
                else:
                    # Fallback to dictionary synthesis for ad-hoc or legacy tests
                    alert_data = {
                        "alert_id": item.get("alert_id", f"ALT-{line_no:04d}"),
                        "rule_id": item.get("technique_id", "UNKNOWN"),
                        "rule_name": item.get("technique_name", f"Rule for {item.get('technique_id', 'UNKNOWN')}"),
                        # Constant severity: deriving it from the expected label would leak the answer.
                        "severity": "medium",
                        "timestamp": "2026-10-10T08:00:00Z",
                        "host_name": "EVAL-HOST-01",
                        "user_name": "eval_user",
                        "raw_event": {"notes": item.get("notes", "")}
                    }

                identity: Dict[str, Dict[str, str]] = {}
                if self.sanitize_label_leakage:
                    alert_data, identity = self._sanitize_with_identity(
                        alert_data, align_flat_fields=self.align_flat_fields)
                for proxy in (self.elastic_proxy, self.allowlist_proxy, self.inventory_proxy):
                    if proxy is not None:
                        proxy.set_identity(identity)
                pipeline_res = self.orchestrator.run_pipeline(alert_data)
                trace = pipeline_res.fact_finding.investigation_trace or []
                actual_decision = pipeline_res.verdict.decision.value
                expected_verdict = item.get("expected_verdict", "Escalate")
                is_match = (actual_decision.lower() == expected_verdict.lower())

                record = {
                    "alert_id": item.get("alert_id") or pipeline_res.alert.alert_id,
                    "file_path": file_path or "inline_mock",
                    "technique_id": item.get("technique_id", pipeline_res.alert.rule_id),
                    "technique_name": item.get("technique_name", pipeline_res.alert.rule_name),
                    "scenario_type": item.get("scenario_type", "unknown"),
                    "split": item.get("split"),
                    "expected": expected_verdict,
                    "actual": actual_decision,
                    "match": is_match,
                    "confidence": pipeline_res.verdict.confidence_score,
                    "processing_time_ms": pipeline_res.processing_time_ms,
                    "reasoning": pipeline_res.verdict.reasoning,
                    "recommended_playbook": pipeline_res.verdict.recommended_playbook,
                    "risk_factors": pipeline_res.verdict.risk_factors or [],
                    # What Stage 2 received from Stage 1 (pseudonymized, as in the prompt).
                    "evidence_extracted": list(pipeline_res.fact_finding.evidence_extracted or []),
                    "verdict_source": pipeline_res.verdict.verdict_source,
                    # False = the benign sample matches an exclusion of the real Kibana rule,
                    # so it could never be produced as an alert in the lab.
                    "rule_would_fire": item.get("rule_would_fire", True) is not False,
                    "fact_finding_mode": pipeline_res.fact_finding.fact_finding_mode,
                    "agent_tool_calls": sum(1 for t in trace if t.get("status") in ("ok", "empty", "error")),
                    "agent_tool_hits": sum(1 for t in trace if t.get("status") == "ok"),
                    "agent_tool_errors": sum(1 for t in trace if t.get("status") == "error"),
                    "investigation_trace": trace,
                }
                results.append(record)

        if split is not None:
            logger.info(f"Split '{split}': {len(results)} alert(s) kept, {skipped_other_split} from other splits skipped.")
            if not results:
                logger.warning(f"No ground-truth row has split='{split}' in {ground_truth_path}.")

        report = {
            "mode": self.mode_label,
            "split": split,
            "freeze_commit": os.getenv("FREEZE_COMMIT") or None,
            "model_name": self.model_name if "llm" in self.mode else "none",
            "fact_finding_mode": getattr(self.orchestrator, "fact_finding_mode", "deterministic"),
            "max_investigation_steps": self.max_investigation_steps,
            **self.summarize_agent_coverage(results),
            "enable_enrichment": self.enable_enrichment,
            "enrichment_configured": bool(self.elastic_url),
            "include_severity": self.include_severity,
            "label_leakage_sanitized": self.sanitize_label_leakage,
            "temperature": getattr(self.orchestrator.verdict_agent, "temperature", None),
            "seed": getattr(self.orchestrator.ollama_client, "seed", None),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "total_alerts": len(results),
            "matches": sum(1 for r in results if r["match"]),
            "mismatches": sum(1 for r in results if not r["match"]),
            **self.summarize_results(results),
            "results": results
        }

        if report["fact_finding_mode"] == "agentic" and results and report["agent_alerts_with_data"] == 0:
            logger.warning(
                "Agentic fact-finding found NO Elastic data for any benchmark alert. The comparison with "
                "deterministic mode is not meaningful: the alerts' hosts/processes have no telemetry in this cluster."
            )

        if save_results:
            self._save_run_results(report)

        return report

    @staticmethod
    def summarize_agent_coverage(results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """How much the agentic investigator actually found (0 everywhere = nothing to compare)."""
        agentic = [r for r in results if r.get("fact_finding_mode") == "agentic"]
        if not agentic:
            return {}
        n = len(agentic)
        return {
            "agent_alerts_with_data": sum(1 for r in agentic if r["agent_tool_hits"] > 0),
            "agent_data_coverage": round(sum(1 for r in agentic if r["agent_tool_hits"] > 0) / n, 4),
            "agent_mean_tool_calls": round(sum(r["agent_tool_calls"] for r in agentic) / n, 2),
            "agent_tool_errors": sum(r["agent_tool_errors"] for r in agentic),
        }

    @staticmethod
    def summarize_results(results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Headline metrics plus the realistic-only subset and per-group breakdowns."""
        realistic = [r for r in results if r.get("rule_would_fire", True)]
        return {
            "metrics": MetricsCalculator.calculate_metrics(results),
            "metrics_realistic_only": MetricsCalculator.calculate_metrics(realistic),
            "excluded_unrealistic_alerts": [
                r["alert_id"] for r in results if not r.get("rule_would_fire", True)
            ],
            "metrics_by_technique": MetricsCalculator.calculate_breakdown(results, "technique_id"),
            "metrics_by_scenario_type": MetricsCalculator.calculate_breakdown(results, "scenario_type"),
            **({"metrics_by_split": MetricsCalculator.calculate_breakdown(results, "split")}
               if any(r.get("split") for r in results) else {}),
        }

    # Fields of a raw Kibana alert that reveal analyst handling or the lab identity.
    # rule.meta / rule.parameters.meta carry the Kibana URL (lab NAT address).
    _RAW_DROP_PREFIXES = ("kibana.alert.workflow_", "signal.status", "signal.reason",
                          "kibana.alert.rule.meta", "kibana.alert.rule.parameters.meta")
    # Built-in accounts are not identities and appear in paths like NT AUTHORITY\SYSTEM.
    _GENERIC_ACCOUNTS = frozenset({"system", "local service", "network service"})
    _RAW_DROP_KEYS = ("kibana.alert.reason", "kibana.alert.status")
    # ATT&CK technique IDs in free text (a task named T1053_005_OnLogon) tell the model the label:
    # attack runs carry them, benign ones never do. Same pattern as scripts/check_leakage.py.
    _TECHNIQUE_ID_RE = re.compile(r"(?<![A-Za-z0-9])T1\d{3}(?:[._]\d{3})?", re.I)
    # The rule definition and the original event keep their IDs: the rule's threat block is the
    # pipeline's technique key and is identical for both classes (same paths as check_leakage.ALLOW_PATHS).
    _TECHNIQUE_ID_KEEP_PATHS = ("kibana.alert.rule", ".threat", "kibana.alert.original_event")
    # One fixed neutral word for every alert and both classes. It must not look random or like a
    # system task name: "random-looking name" is a true-positive criterion in PB-T1053.005.
    _TECHNIQUE_ID_REPLACEMENT = "Job"
    _HOST_PATHS = (
        ("host", "name"), ("host", "hostname"), ("agent", "name"),
        ("observer", "hostname"), ("winlog", "computer_name"),
    )
    _USER_PATHS = (("user", "name"), ("user", "domain"), ("winlog", "user", "name"))
    _IP_PATHS = (
        ("source", "ip"), ("source", "address"),
        ("destination", "ip"), ("destination", "address"),
        ("suricata", "eve", "flow", "src_ip"), ("suricata", "eve", "flow", "dest_ip"),
        ("suricata", "eve", "src_ip"), ("suricata", "eve", "dest_ip"),
        ("observer", "ip"), ("host", "ip"),
    )
    # DOMAIN\user fields. SourceUser is the only real user on Sysmon Event 10 (LSASS) alerts,
    # where winlog.user.name is just the SYSTEM account that runs Sysmon.
    _ACCOUNT_PATHS = (("winlog", "event_data", "SourceUser"),)

    @staticmethod
    def _class_preserving_ip_mapper():
        """The returned function exposes ``.mapping`` ({real_ip: pseudonym})."""
        return ReplayHarness._ip_mapper_impl()

    @staticmethod
    def _ip_mapper_impl():
        """Maps IPs to documentation ranges while keeping private vs public semantics."""
        import ipaddress
        mapping: Dict[str, str] = {}
        counters = {"private": 0, "public": 0}

        def map_ip(value: Any) -> Any:
            if isinstance(value, list):
                return [map_ip(v) for v in value]
            if not isinstance(value, str) or not value:
                return value
            if value in mapping:
                return mapping[value]
            try:
                ip = ipaddress.ip_address(value)
            except ValueError:
                return value
            kind = "private" if (ip.is_private or ip.is_loopback or ip.is_link_local) else "public"
            counters[kind] += 1
            n = counters[kind]
            mapping[value] = f"10.255.0.{n}" if kind == "private" else f"203.0.113.{n}"
            return mapping[value]

        map_ip.mapping = mapping
        return map_ip

    @staticmethod
    def _set_path(doc: Dict[str, Any], path: tuple, fn) -> None:
        node: Any = doc
        for key in path[:-1]:
            if not isinstance(node, dict) or key not in node:
                break
            node = node[key]
        else:
            if isinstance(node, dict) and path[-1] in node and node[path[-1]] not in (None, ""):
                node[path[-1]] = fn(node[path[-1]])
        flat = ".".join(path)
        if flat in doc and doc[flat] not in (None, ""):
            doc[flat] = fn(doc[flat])

    @staticmethod
    def _pseudonymizer(pseudonym: str, seen: Dict[str, str]):
        """Returns a replacement fn that records the first real value it replaces."""
        def replace(value: Any) -> str:
            if isinstance(value, str) and value and pseudonym not in seen:
                seen[pseudonym] = value
            return pseudonym
        return replace

    @classmethod
    def _sanitize_raw_kibana_source(cls, src: Dict[str, Any], identity: Optional[Dict[str, Dict[str, str]]] = None) -> None:
        """In-place removal of label-revealing metadata from a Kibana ``_source`` doc."""
        identity = identity if identity is not None else {}
        hosts, users = identity.setdefault("hosts", {}), identity.setdefault("users", {})
        for key in list(src.keys()):
            if key in cls._RAW_DROP_KEYS or key.startswith(cls._RAW_DROP_PREFIXES):
                src.pop(key, None)
        if isinstance(src.get("kibana"), dict):
            alert_block = src["kibana"].get("alert")
            if isinstance(alert_block, dict):
                for key in [k for k in alert_block if k.startswith("workflow_") or k in ("reason", "status")]:
                    alert_block.pop(key, None)
                rule_block = alert_block.get("rule")
                if isinstance(rule_block, dict):
                    rule_block.pop("meta", None)
                    if isinstance(rule_block.get("parameters"), dict):
                        rule_block["parameters"].pop("meta", None)
        if isinstance(src.get("kibana.alert.rule.parameters"), dict):
            src["kibana.alert.rule.parameters"].pop("meta", None)

        # host.name / user.name come first in the path lists, so they win as the real identity
        for path in cls._HOST_PATHS:
            cls._set_path(src, path, cls._pseudonymizer("benchmark-host", hosts))
        for path in cls._USER_PATHS:
            cls._set_path(src, path, cls._pseudonymizer("benchmark-user", users))
        for path in cls._ACCOUNT_PATHS:
            cls._set_path(src, path, cls._account_pseudonymizer(users))

        map_ip = cls._class_preserving_ip_mapper()
        for path in cls._IP_PATHS:
            cls._set_path(src, path, map_ip)
        related = src.get("related")
        if isinstance(related, dict) and isinstance(related.get("ip"), list):
            related["ip"] = [map_ip(ip) for ip in related["ip"]]
        if isinstance(related, dict) and isinstance(related.get("hosts"), list):
            related["hosts"] = ["benchmark-host" for _ in related["hosts"]]
        if isinstance(related, dict) and isinstance(related.get("user"), list):
            related["user"] = ["benchmark-user" for _ in related["user"]]
        identity["ips"] = {pseudo: real for real, pseudo in map_ip.mapping.items()}
        cls._scrub_free_text(src, identity)
        cls._scrub_technique_ids(src)
        # Atomic Red Team names in paths, values and payloads mark the attack class (ADR-015).
        for key in list(src):
            if not any(keep in f".{key}" for keep in cls._TECHNIQUE_ID_KEEP_PATHS) and key != "kibana":
                src[key] = cls._scrub_lab_artifacts(src[key])

    _LAB_ARTIFACT_RE = re.compile(
        r"Atomic[ _-]?Red[ _-]?Team|\batomics?\b|\bart-marker\b|(?-i:\bART\b)", re.IGNORECASE)

    # Sysmon events that carry no command line and no parent process in the lab's raw
    # alerts (ProcessAccess 10, NetworkConnect 3, RegistryEvent 13).
    _NO_PROCESS_DETAIL_EVENTS = ("3", "10", "13")

    @classmethod
    def _scrub_technique_ids(cls, doc: Any, path: str = "") -> Any:
        """
        In place: replaces every ATT&CK technique-ID token (T1053, T1053.005, T1053_005_OnLogon)
        with one fixed neutral word, except under the rule-definition paths. Runs at replay time
        only; the alert files on disk are never changed.
        """
        if any(keep in path for keep in cls._TECHNIQUE_ID_KEEP_PATHS):
            return doc
        if isinstance(doc, str):
            return cls._TECHNIQUE_ID_RE.sub(cls._TECHNIQUE_ID_REPLACEMENT, doc)
        if isinstance(doc, dict):
            for k in doc:
                doc[k] = cls._scrub_technique_ids(doc[k], f"{path}.{k}")
            return doc
        if isinstance(doc, list):
            for i, v in enumerate(doc):
                doc[i] = cls._scrub_technique_ids(v, f"{path}[{i}]")
            return doc
        return doc

    @classmethod
    def _is_generic_account(cls, value: Any) -> bool:
        return isinstance(value, str) and value.rsplit("\\", 1)[-1].strip().lower() in cls._GENERIC_ACCOUNTS

    @classmethod
    def _account_pseudonymizer(cls, users: Dict[str, str]):
        """DOMAIN\\user values: built-in accounts are kept; a user already seen reuses its pseudonym."""
        def replace(value: Any) -> Any:
            if not isinstance(value, str) or cls._is_generic_account(value):
                return value
            account = value.rsplit("\\", 1)[-1].lower()
            for pseudo, real in users.items():
                if isinstance(real, str) and real.rsplit("\\", 1)[-1].lower() == account:
                    return pseudo
            users.setdefault("benchmark-source-user", value)
            return "benchmark-source-user"
        return replace

    @classmethod
    def _scrub_free_text(cls, doc: Any, identity: Dict[str, Dict[str, str]]) -> None:
        """
        Replaces the real host/user/IP values (found via the fixed paths) wherever else
        they occur as text: message, process.working_directory, winlog.event_data.ParentUser...
        """
        import re
        pairs = []
        for group in ("hosts", "users"):
            for pseudo, real in (identity.get(group) or {}).items():
                if not isinstance(real, str):
                    continue
                # DOMAIN\user: also scrub the bare account, as in C:\Users\<user>\...
                for term in {real, real.rsplit("\\", 1)[-1]}:
                    if len(term) >= 3 and not cls._is_generic_account(term):
                        pairs.append((re.compile(r"(?<![\w-])" + re.escape(term) + r"(?![\w-])", re.I), pseudo))
        for pseudo, real in (identity.get("ips") or {}).items():
            pairs.append((re.compile(r"(?<![\d.])" + re.escape(real) + r"(?![\d.])"), pseudo))
        if not pairs:
            return
        pairs.sort(key=lambda p: -len(p[0].pattern))  # FQDN before its short name

        def scrub(value: Any) -> Any:
            if isinstance(value, str):
                for pattern, pseudo in pairs:
                    value = pattern.sub(pseudo, value)
                return value
            if isinstance(value, dict):
                for k in value:
                    value[k] = scrub(value[k])
                return value
            if isinstance(value, list):
                return [scrub(v) for v in value]
            return value

        scrub(doc)

    @classmethod
    def _sanitize_benchmark_alert(cls, alert_data: Dict[str, Any]) -> Dict[str, Any]:
        """Remove metadata that reveals the expected label in the benchmark."""
        return cls._sanitize_with_identity(alert_data)[0]

    @classmethod
    def _sanitize_with_identity(cls, alert_data: Dict[str, Any], align_flat_fields: bool = False):
        """
        Like _sanitize_benchmark_alert, but also returns the identity map
        {"hosts"|"users"|"ips": {pseudonym: real}} so enrichment can still
        query Elastic with the real values (see PseudonymizedElasticClient).
        """
        sanitized = deepcopy(alert_data)
        identity: Dict[str, Dict[str, str]] = {"hosts": {}, "users": {}, "ips": {}}

        # Raw Kibana alert (search hit or bare _source)
        if "_source" in sanitized or "kibana.alert.uuid" in sanitized:
            # The flattened ``fields`` block duplicates every value (incl. workflow status).
            sanitized.pop("fields", None)
            src = sanitized["_source"] if isinstance(sanitized.get("_source"), dict) else sanitized
            cls._sanitize_raw_kibana_source(src, identity)
            return sanitized, identity

        # Flat, pre-normalized alert. These are the hand-written benign samples of the
        # legacy benchmark; the attacks are raw Kibana alerts. Remove what differs by
        # construction rather than by behaviour (ADR-015): the "BNG-..." alert_id reaches
        # the prompt, and the lab rule stamps the same rule name on both classes.
        sanitized.pop("reason", None)
        import hashlib
        for key in ("alert_id", "rule_uuid"):
            if sanitized.get(key):
                sanitized[key] = hashlib.sha256(str(sanitized[key]).encode("utf-8")).hexdigest()
        lab_rule = _LAB_RULE_NAMES.get((sanitized.get("rule_id"), sanitized.get("telemetry_source")))
        if lab_rule:
            sanitized["rule_name"] = lab_rule
        if sanitized.get("telemetry_source") == "suricata":
            # Suricata alerts from the lab carry no host or user (only IPs).
            sanitized.pop("host_name", None)
            sanitized.pop("user_name", None)
        if align_flat_fields:
            cls._align_flat_fields(sanitized)
        sanitized = cls._scrub_flat_lab_artifacts(sanitized)
        if sanitized.get("host_name"):
            identity["hosts"]["benchmark-host"] = sanitized["host_name"]
            sanitized["host_name"] = "benchmark-host"
        if sanitized.get("user_name"):
            identity["users"]["benchmark-user"] = sanitized["user_name"]
            sanitized["user_name"] = "benchmark-user"
        network = sanitized.get("network_context")
        if isinstance(network, dict):
            map_ip = cls._class_preserving_ip_mapper()
            network["source_ip"] = map_ip(network.get("source_ip")) if network.get("source_ip") else None
            network["destination_ip"] = map_ip(network.get("destination_ip")) if network.get("destination_ip") else None
            network["suricata_signature"] = None
            network["suricata_category"] = None
            identity["ips"] = {pseudo: real for real, pseudo in map_ip.mapping.items()}
        return sanitized, identity

    @classmethod
    def _scrub_flat_lab_artifacts(cls, sanitized: Dict[str, Any]) -> Dict[str, Any]:
        """Lab-artifact scrub for flat samples; rule_id and rule_name are the rule's and stay."""
        for k in list(sanitized):
            if k not in ("rule_id", "rule_name"):
                sanitized[k] = cls._scrub_lab_artifacts(sanitized[k])
        return sanitized

    @classmethod
    def _scrub_lab_artifacts(cls, doc: Any) -> Any:
        if isinstance(doc, str):
            return cls._LAB_ARTIFACT_RE.sub(cls._TECHNIQUE_ID_REPLACEMENT, doc)
        if isinstance(doc, dict):
            return {k: cls._scrub_lab_artifacts(v) for k, v in doc.items()}
        if isinstance(doc, list):
            return [cls._scrub_lab_artifacts(v) for v in doc]
        return doc

    @classmethod
    def _align_flat_fields(cls, sanitized: Dict[str, Any]) -> None:
        """
        Give a hand-written sample only the fields the lab's raw alert of the same Sysmon
        event carries (thesis review R8, format-confound test; ADR-015): events 3, 10 and 13
        have no command line and no parent process.
        """
        if sanitized.get("telemetry_source") == "suricata":
            # The lab's Suricata alerts say to_server/to_client; the samples say ingress/egress.
            net = sanitized.get("network_context")
            if isinstance(net, dict) and net.get("direction") in ("ingress", "egress"):
                net["direction"] = "to_server"
            return
        if sanitized.get("telemetry_source") != "sysmon":
            return
        if str(sanitized.get("event_code")) not in cls._NO_PROCESS_DETAIL_EVENTS:
            return
        pc = sanitized.get("process_context")
        if not isinstance(pc, dict):
            return
        proc = pc.get("process")
        if isinstance(proc, dict):
            proc["command_line"] = None
            proc["args"] = []
        pc["parent_process"] = None

    def _save_run_results(self, report: Dict[str, Any]) -> None:
        """Saves evaluation report to JSON and CSV summaries in results_dir."""
        # with/without enrichment must not share a file name
        mode_str = report["mode"] + ("" if report.get("enable_enrichment", True) else "_noenrich")
        timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

        # 1. Save detailed JSON (latest and timestamped)
        latest_json_path = os.path.join(self.results_dir, f"eval_{mode_str}_latest.json")
        archived_json_path = os.path.join(self.results_dir, f"eval_{mode_str}_{timestamp_str}.json")

        with open(latest_json_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        with open(archived_json_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

        # 2. Save summary CSV
        csv_path = os.path.join(self.results_dir, f"eval_{mode_str}_summary.csv")
        fieldnames = [
            "alert_id",
            "technique_id",
            "scenario_type",
            "expected",
            "actual",
            "match",
            "confidence",
            "processing_time_ms",
            "verdict_source",
            "rule_would_fire",
            "fact_finding_mode",
            "agent_tool_calls",
            "agent_tool_hits",
        ]
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for r in report["results"]:
                writer.writerow({
                    "alert_id": r["alert_id"],
                    "technique_id": r["technique_id"],
                    "scenario_type": r["scenario_type"],
                    "expected": r["expected"],
                    "actual": r["actual"],
                    "match": r["match"],
                    "confidence": r["confidence"],
                    "processing_time_ms": f"{r['processing_time_ms']:.2f}",
                    "verdict_source": r.get("verdict_source", ""),
                    "rule_would_fire": r.get("rule_would_fire", True),
                    "fact_finding_mode": r.get("fact_finding_mode", "deterministic"),
                    "agent_tool_calls": r.get("agent_tool_calls", 0),
                    "agent_tool_hits": r.get("agent_tool_hits", 0),
                })

        logger.info(f"[{mode_str.upper()}] Evaluation results saved to {latest_json_path} and {csv_path}")

    @classmethod
    def run_comparative_benchmark(
        cls,
        modes: Optional[List[str]] = None,
        model_name: str = "llama3:8b",
        ground_truth_path: str = "data/ground_truth.jsonl",
        results_dir: str = "evaluation/results",
        enable_enrichment: bool = True,
        include_severity: bool = False,
        sanitize_label_leakage: bool = True,
        fact_finding_mode: str = "deterministic",
        max_investigation_steps: int = 5,
        split: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Runs multiple triage modes sequentially and outputs a unified comparative benchmark table.
        """
        modes = modes or ["heuristic", "llm_no_rag", "llm_rag"]
        benchmark_results = {}

        for mode in modes:
            logger.info(f"========== Running Benchmark Mode: {mode.upper()} ==========")
            harness = cls.create_for_mode(
                mode=mode,
                model_name=model_name,
                enable_enrichment=enable_enrichment,
                include_severity=include_severity,
                sanitize_label_leakage=sanitize_label_leakage,
                results_dir=results_dir,
                fact_finding_mode=fact_finding_mode,
                max_investigation_steps=max_investigation_steps,
            )
            report = harness.run_ground_truth_eval(ground_truth_path=ground_truth_path, save_results=True, split=split)
            benchmark_results[mode] = report

        # Construct comparative summary
        comparison = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "model_name": model_name,
            "modes_evaluated": modes,
            "enable_enrichment": enable_enrichment,
            "include_severity": include_severity,
            "label_leakage_sanitized": sanitize_label_leakage,
            "fact_finding_mode": fact_finding_mode,
            "split": split,
            "metrics_comparison": {
                mode: benchmark_results[mode]["metrics"] for mode in modes
            },
            "metrics_comparison_realistic_only": {
                mode: benchmark_results[mode]["metrics_realistic_only"] for mode in modes
            },
            "detailed_reports": benchmark_results
        }

        # Save comparison JSON
        suffix = "_agentic" if fact_finding_mode == "agentic" else ""
        comparison_path = os.path.join(results_dir, f"benchmark_comparison{suffix}_latest.json")
        with open(comparison_path, "w", encoding="utf-8") as f:
            json.dump(comparison, f, indent=2, ensure_ascii=False)

        # Generate Markdown table
        md_path = os.path.join(results_dir, f"benchmark_comparison{suffix}_latest.md")
        cls._export_markdown_comparison(comparison, md_path)

        logger.info(f"Comparative benchmark complete! Reports written to {comparison_path} and {md_path}")
        return comparison

    @staticmethod
    def _export_markdown_comparison(comparison: Dict[str, Any], output_path: str) -> None:
        """Formats comparative metrics into a clean GitHub-style Markdown table."""
        modes = comparison["modes_evaluated"]
        metrics_dict = comparison["metrics_comparison"]

        headers = ["Metric"] + [m.replace("_", " ").title() for m in modes]
        separator = _md_separator(len(headers))

        rows = [
            ("Precision", lambda m: f"{metrics_dict[m]['precision']:.4f}"),
            ("Recall", lambda m: f"{metrics_dict[m]['recall']:.4f}"),
            ("F1-Score", lambda m: f"{metrics_dict[m]['f1_score']:.4f}"),
            ("Cohen's Kappa (vs. ground truth)", lambda m: f"{metrics_dict[m]['cohens_kappa']:.4f}"),
            ("Mean pipeline latency", lambda m: f"{metrics_dict[m]['mean_latency_ms']:.2f} ms"),
        ]
        coverage_rows = [
            ("Coverage (decided / total)", lambda m: f"{metrics_dict[m]['coverage']:.4f}"),
            ("Recall (strict, Unknown = miss)", lambda m: f"{metrics_dict[m]['recall_strict']:.4f}"),
            ("Unknown verdicts", lambda m: str(metrics_dict[m]['unknown_count'])),
            ("LLM -> heuristic fallbacks", lambda m: str(metrics_dict[m]['heuristic_fallback_count'])),
            ("Pipeline error fallbacks", lambda m: str(metrics_dict[m]['error_fallback_count'])),
        ]

        md_lines = [
            "# Multi-Mode Triage Benchmark Comparison",
            f"**Generated:** {comparison['timestamp']}  ",
            f"**LLM Model:** `{comparison['model_name']}`  ",
            "",
            "| " + " | ".join(headers) + " |",
            separator,
        ]

        for label, formatter in rows:
            line_vals = [label] + [formatter(m) for m in modes]
            md_lines.append("| " + " | ".join(line_vals) + " |")

        for label, formatter in coverage_rows:
            line_vals = [label] + [formatter(m) for m in modes]
            md_lines.append("| " + " | ".join(line_vals) + " |")

        realistic = comparison.get("metrics_comparison_realistic_only")
        if realistic:
            md_lines += [
                "",
                "## Realistic-only subset (excludes benign samples the Kibana rule would never fire on)",
                "",
                "| " + " | ".join(headers) + " |",
                separator,
            ]
            for label, key in (("Precision", "precision"), ("Recall", "recall"),
                               ("F1-Score", "f1_score"), ("Cohen's Kappa", "cohens_kappa")):
                md_lines.append("| " + " | ".join([label] + [f"{realistic[m][key]:.4f}" for m in modes]) + " |")

        md_lines += [
            "",
            "_Precision/Recall/F1/Kappa are computed on alerts with a binary decision; "
            "Unknown verdicts are reported via Coverage and penalised in Recall (strict). "
            "Latency is pipeline/inference time, not an operational SOC MTTR._",
            "",
        ]
        with open(output_path, "w", encoding="utf-8") as f:
            f.write("\n".join(md_lines))


    @staticmethod
    def _multirun_label(mode: str, enable_enrichment: bool, fact_finding_mode: str) -> str:
        label = mode
        if fact_finding_mode == "agentic" and mode != "heuristic" and enable_enrichment:
            label += "_agentic"
        if not enable_enrichment:
            label += "_noenrich"
        return label

    @classmethod
    def run_multi_run_benchmark(
        cls,
        mode: str = "llm_rag",
        model_name: str = "llama3:8b",
        runs: int = 5,
        enable_enrichment: bool = True,
        include_severity: bool = False,
        ground_truth_path: str = "data/ground_truth.jsonl",
        results_dir: str = "evaluation/results",
        sanitize_label_leakage: bool = True,
        fact_finding_mode: str = "deterministic",
        max_investigation_steps: int = 5,
        output_path: Optional[str] = None,
        resume: bool = False,
        fresh: bool = False,
        config_meta: Optional[Dict[str, Any]] = None,
        split: Optional[str] = None,
        seed_base: Optional[int] = None,
        align_flat_fields: bool = False,
        criteria_rule: bool = True,
    ) -> Dict[str, Any]:
        """
        Executes K repeated benchmark evaluations for a single configuration,
        calculating Mean ± Std Dev across runs to measure statistical variance.

        Progress is saved after every run. ``resume`` continues an unfinished
        file (only if its settings match); ``fresh`` discards it. With neither,
        an unfinished file is never silently overwritten.

        ``seed_base`` gives run i the sampling seed ``seed_base + i - 1``, so the
        runs are distinct samples; without it every run uses the fixed seed 42
        and the runs only show reproducibility. Every run keeps its per-alert
        decisions, and the file records the commit, model digest, runtime and hardware.
        """
        out_path = output_path or os.path.join(
            results_dir,
            f"eval_multirun_{cls._multirun_label(mode, enable_enrichment, fact_finding_mode)}_{runs}runs.json",
        )
        settings = {
            "mode": mode,
            "model_name": model_name,
            "enable_enrichment": enable_enrichment,
            "include_severity": include_severity,
            "sanitize_label_leakage": sanitize_label_leakage,
            "fact_finding_mode": fact_finding_mode,
            "max_investigation_steps": max_investigation_steps,
            "ground_truth_path": ground_truth_path,
            "ground_truth_sha256": _sha256_of(ground_truth_path),
            "split": split,
            "seed_base": seed_base,
            "align_flat_fields": align_flat_fields,
            "criteria_rule": criteria_rule,
        }
        _guard_holdout(ground_truth_path, split)
        provenance: Optional[Dict[str, Any]] = None

        completed: List[Dict[str, Any]] = []
        started_at = datetime.now(timezone.utc).isoformat()
        if os.path.exists(out_path) and not fresh:
            with open(out_path, "r", encoding="utf-8") as f:
                previous = json.load(f)
            prev_settings = previous.get("settings") or {}
            if resume:
                mismatched = [k for k in _RESUME_KEYS if prev_settings.get(k) != settings.get(k)]
                if mismatched:
                    raise RuntimeError(
                        f"Cannot resume {out_path}: settings differ ({', '.join(mismatched)}). "
                        "Use --fresh to start this configuration over."
                    )
                completed = list(previous.get("individual_runs") or [])
                started_at = previous.get("started_at", started_at)
                provenance = previous.get("provenance")
                logger.info(f"Resuming {out_path}: {len(completed)} run(s) already done.")
            elif previous.get("status") == "in_progress":
                raise RuntimeError(
                    f"{out_path} holds an unfinished run "
                    f"({len(previous.get('individual_runs') or [])}/{previous.get('runs_requested')} done). "
                    "Re-run with --resume to continue it, or --fresh to discard it."
                )
            elif previous.get("status") == "complete":
                raise RuntimeError(
                    f"{out_path} already holds a finished result. Use --resume to keep it "
                    "(finished configurations are skipped), or --fresh to run it again and replace it."
                )

        def build(status: str, effective_ff: str, seed: Any) -> Dict[str, Any]:
            metrics_list = [r["metrics"] for r in completed]
            realistic_list = [r.get("metrics_realistic_only") or r["metrics"] for r in completed]
            label = cls._multirun_label(mode, enable_enrichment, effective_ff)
            agentic_runs = [r for r in completed if "agent_data_coverage" in r]
            return {
                **(config_meta or {}),
                "status": status,
                "mode": label,
                "model_name": model_name,
                "fact_finding_mode": effective_ff,
                "max_investigation_steps": max_investigation_steps,
                "runs_requested": runs,
                "runs_completed": len(completed),
                "enable_enrichment": enable_enrichment,
                "include_severity": include_severity,
                "enrichment_configured": bool(os.getenv("ELASTIC_URL")),
                "label_leakage_sanitized": sanitize_label_leakage,
                "seed": seed,
                "settings": {**settings, "fact_finding_mode": fact_finding_mode},
                "provenance": provenance,
                "started_at": started_at,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "heuristic_fallbacks_total": sum(r["metrics"].get("heuristic_fallback_count", 0) for r in completed),
                "error_fallbacks_total": sum(r["metrics"].get("error_fallback_count", 0) for r in completed),
                **({"agent_data_coverage_mean": round(
                    sum(r["agent_data_coverage"] for r in agentic_runs) / len(agentic_runs), 4)} if agentic_runs else {}),
                "aggregate_metrics": MetricsCalculator.calculate_aggregate_metrics(metrics_list),
                "aggregate_metrics_realistic_only": MetricsCalculator.calculate_aggregate_metrics(realistic_list),
                "individual_runs": completed,
            }

        effective_ff = completed[-1].get("fact_finding_mode", fact_finding_mode) if completed else fact_finding_mode
        seed = completed[-1].get("seed") if completed else None
        logger.info(f"========== Multi-Run Benchmark [{mode.upper()}] runs {len(completed) + 1}..{runs} -> {out_path} ==========")

        for i in range(len(completed) + 1, runs + 1):
            logger.info(f"--- Iteration {i}/{runs} for Mode [{mode}] ---")
            harness = cls.create_for_mode(
                mode=mode,
                model_name=model_name,
                enable_enrichment=enable_enrichment,
                include_severity=include_severity,
                sanitize_label_leakage=sanitize_label_leakage,
                results_dir=results_dir,
                fact_finding_mode=fact_finding_mode,
                max_investigation_steps=max_investigation_steps,
                seed=42 if seed_base is None else seed_base + i - 1,
                align_flat_fields=align_flat_fields,
            )
            harness.orchestrator.verdict_agent.criteria_rule = criteria_rule
            if provenance is None:
                llm = getattr(harness.orchestrator, "ollama_client", None)
                provenance = _run_provenance(model_name, getattr(llm, "base_url", None) if llm else None)
            report = harness.run_ground_truth_eval(ground_truth_path=ground_truth_path, save_results=False, split=split)
            effective_ff = report["fact_finding_mode"]
            seed = getattr(harness.orchestrator.ollama_client, "seed", None)
            completed.append({
                "iteration": i,
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "fact_finding_mode": effective_ff,
                "seed": seed,
                "matches": report["matches"],
                "mismatches": report["mismatches"],
                "metrics": report["metrics"],
                "metrics_realistic_only": report["metrics_realistic_only"],
                "decisions": _per_alert_decisions(report["results"]),
                **{k: v for k, v in report.items() if k.startswith("agent_")},
            })
            m = report["metrics"]
            if m.get("heuristic_fallback_count") or m.get("error_fallback_count"):
                logger.warning(
                    f"Run {i}: {m.get('heuristic_fallback_count', 0)} LLM->heuristic fallback(s) and "
                    f"{m.get('error_fallback_count', 0)} pipeline error(s). These verdicts are not LLM "
                    "decisions; check that nothing else is using Ollama and that OLLAMA_TIMEOUT is high enough."
                )
            _write_json_atomic(out_path, build("in_progress" if i < runs else "complete", effective_ff, seed))
            logger.info(f"Saved progress: {i}/{runs} run(s) -> {out_path}")

        summary = build("complete", effective_ff, seed)
        _write_json_atomic(out_path, summary)
        logger.info(f"Multi-run evaluation complete! Summary saved to {out_path}")
        return summary

    @classmethod
    def run_full_ablation_suite(
        cls,
        model_name: str = "llama3:8b",
        runs: int = 5,
        include_severity: bool = False,
        ground_truth_path: str = "data/ground_truth.jsonl",
        results_dir: str = "evaluation/results/ablation",
        sanitize_label_leakage: bool = True,
        include_agentic: bool = False,
        max_investigation_steps: int = 5,
        config_ids: Optional[List[str]] = None,
        resume: bool = False,
        fresh: bool = False,
        split: Optional[str] = None,
        seed_base: Optional[int] = None,
        align_flat_fields: bool = False,
    ) -> Dict[str, Any]:
        """
        Runs the ablation matrix (all of ABLATION_CONFIGS, or only ``config_ids``),
        one configuration after another, each into ablation_<config_id>.json,
        then merges every finished configuration into the summary table.

        1. Heuristic Baseline (deterministic rules + Stage 1 enrichment)
        2. LLM Zero-Shot (No RAG, No Enrich)
        3. LLM + Stage 1 Enrich (Enrichment only)
        4. LLM + RAG Playbooks (RAG only, No Enrich)
        5. Full Proposed Pipeline (Stage 1 Enrich + Stage 2 RAG)
        6. (optional) Full Pipeline with agentic Stage 1 (LLM tool-calling investigation)
        """
        unknown = [c for c in (config_ids or []) if c not in ABLATION_CONFIG_IDS]
        if unknown:
            raise ValueError(f"Unknown ablation config(s): {unknown}. Choose from {ABLATION_CONFIG_IDS}")
        selected = config_ids or [
            c["config_id"] for c in ABLATION_CONFIGS if include_agentic or not c.get("optional")
        ]
        os.makedirs(results_dir, exist_ok=True)
        logger.info(f"========== ABLATION SUITE: {', '.join(selected)} (N={runs} runs/config) ==========")

        for cfg in ABLATION_CONFIGS:
            cid = cfg["config_id"]
            if cid not in selected:
                continue
            cfg_runs = 1 if cfg.get("single_run") else runs
            logger.info(f"\n[Ablation Matrix] Evaluating: {cfg['label']} ({cfg_runs} iterations)...")
            cls.run_multi_run_benchmark(
                mode=cfg["mode"],
                model_name=model_name,
                runs=cfg_runs,
                enable_enrichment=cfg["enable_enrichment"],
                include_severity=include_severity,
                ground_truth_path=ground_truth_path,
                results_dir=results_dir,
                sanitize_label_leakage=sanitize_label_leakage,
                fact_finding_mode=cfg.get("fact_finding_mode", "deterministic"),
                max_investigation_steps=max_investigation_steps,
                output_path=os.path.join(results_dir, f"ablation_{cid}.json"),
                resume=resume,
                fresh=fresh,
                config_meta={"config_id": cid, "label": cfg["label"]},
                split=split,
                seed_base=seed_base,
                align_flat_fields=align_flat_fields,
                criteria_rule=cfg.get("criteria_rule", True),
            )

        return cls.merge_ablation_results(results_dir)

    @classmethod
    def merge_ablation_results(cls, results_dir: str = "evaluation/results/ablation") -> Dict[str, Any]:
        """
        Builds ablation_study_summary.{json,md} from every finished
        ablation_<config_id>.json in results_dir. Unfinished, missing and
        inconsistent configurations are listed instead of silently mixed in.
        """
        suite_results: Dict[str, Any] = {}
        missing: List[str] = []
        incomplete: Dict[str, str] = {}
        seen: Dict[str, Dict[str, List[str]]] = {k: {} for k in _SHARED_KEYS}

        for cfg in ABLATION_CONFIGS:
            cid = cfg["config_id"]
            path = os.path.join(results_dir, f"ablation_{cid}.json")
            if not os.path.exists(path):
                if not cfg.get("optional"):
                    missing.append(cid)
                continue
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if data.get("status") != "complete":
                incomplete[cid] = f"{data.get('runs_completed', 0)}/{data.get('runs_requested')} runs"
                continue
            settings = data.get("settings") or {}
            for k in _SHARED_KEYS:
                seen[k].setdefault(json.dumps(settings.get(k)), []).append(cid)
            suite_results[cid] = {
                "label": data.get("label", cfg["label"]),
                "runs": data.get("runs_completed"),
                "fact_finding_mode": data.get("fact_finding_mode"),
                "enable_enrichment": data.get("enable_enrichment"),
                "finished_at": data.get("timestamp"),
                "heuristic_fallbacks_total": data.get("heuristic_fallbacks_total", 0),
                "error_fallbacks_total": data.get("error_fallbacks_total", 0),
                **({"agent_data_coverage_mean": data["agent_data_coverage_mean"]}
                   if "agent_data_coverage_mean" in data else {}),
                "aggregate": data.get("aggregate_metrics", {}),
                "aggregate_realistic_only": data.get("aggregate_metrics_realistic_only", {}),
            }

        inconsistent = {k: v for k, v in seen.items() if len(v) > 1}
        first = lambda k: json.loads(next(iter(seen[k]))) if seen[k] else None  # noqa: E731
        summary = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "model_name": first("model_name"),
            "severity_in_prompt": bool(first("include_severity")),
            "label_leakage_sanitized": first("sanitize_label_leakage"),
            "ground_truth_sha256": first("ground_truth_sha256"),
            "split": first("split"),
            "suite_results": suite_results,
            "missing_configs": missing,
            "incomplete_configs": incomplete,
            "inconsistent_settings": inconsistent,
        }
        if inconsistent:
            logger.warning(f"Ablation configurations were run with different settings: {inconsistent}")
        if not suite_results:
            # never replace an existing summary with an empty one
            logger.warning(f"No finished ablation_<config>.json in {results_dir}; summary files left unchanged.")
            return summary

        md_path = os.path.join(results_dir, "ablation_study_summary.md")
        cls._export_ablation_markdown(summary, md_path)
        json_path = os.path.join(results_dir, "ablation_study_summary.json")
        _write_json_atomic(json_path, summary)
        logger.info(f"Ablation summary written to {md_path} and {json_path}")
        return summary

    @staticmethod
    def _export_ablation_markdown(summary: Dict[str, Any], output_path: str) -> None:
        """Formats ablation suite aggregate metrics into a research-grade Markdown table."""
        suite = summary["suite_results"]
        headers = ["Configuration", "Runs", "Precision", "Recall", "F1-Score", "Cohen's Kappa (κ)",
                   "Coverage", "Mean Time (MTTR)", "Fallbacks (LLM→heur. / errors)"]
        sha = summary.get("ground_truth_sha256")

        lines = [
            "# Empirical Ablation Study: Component Breakdown & Reproducibility",
            f"**Generated:** {summary['timestamp']}  ",
            f"**Evaluated Model:** `{summary.get('model_name')}`  ",
            f"**Telemetry Severity in Prompt:** `{'Enabled' if summary.get('severity_in_prompt') else 'DISABLED (Pure Telemetry Reasoning)'}`  ",
            f"**Ground truth SHA-256:** `{sha[:16] + '…' if sha else 'unknown'}`  ",
            "",
            "| " + " | ".join(headers) + " |",
            _md_separator(len(headers)),
        ]

        for data in suite.values():
            agg = data["aggregate"]
            fmt = lambda k, unit="": agg.get(f"{k}_formatted") or f"{agg.get(f'{k}_mean', 0.0):.4f}{unit}"  # noqa: E731
            row = [
                data["label"], str(data["runs"]), fmt("precision"), fmt("recall"), fmt("f1_score"),
                fmt("cohens_kappa"), fmt("coverage"), fmt("mttr_ms", " ms"),
                f"{data.get('heuristic_fallbacks_total', 0)} / {data.get('error_fallbacks_total', 0)}",
            ]
            lines.append("| " + " | ".join(row) + " |")

        notes = []
        if summary.get("missing_configs"):
            notes.append(f"Not run yet: {', '.join(summary['missing_configs'])}.")
        if summary.get("incomplete_configs"):
            notes.append("Unfinished (excluded): " + ", ".join(f"{k} ({v})" for k, v in summary["incomplete_configs"].items()) + ".")
        if summary.get("inconsistent_settings"):
            notes.append("WARNING, configurations differ in: " + ", ".join(summary["inconsistent_settings"]) + ".")
        if any(d.get("heuristic_fallbacks_total") or d.get("error_fallbacks_total") for d in suite.values()):
            notes.append("Some verdicts came from fallbacks, not the LLM; those rows are not pure LLM results.")
        for d in suite.values():
            if "agent_data_coverage_mean" in d:
                notes.append(f"{d['label']}: agentic Stage 1 found Elastic data for "
                             f"{d['agent_data_coverage_mean']:.0%} of alerts.")
        if notes:
            lines += ["", "**Notes**", ""] + [f"- {n}" for n in notes]

        lines.append("")
        with open(output_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))


def main():
    # .env (ELASTIC_URL, API key) is loaded only by the command-line entry point, never on
    # import: importing the harness, e.g. from tests, must not point anything at the lab.
    try:
        from dotenv import load_dotenv
        load_dotenv(override=True)
    except ImportError:
        pass
    parser = argparse.ArgumentParser(description="Replay Harness for LLM Alert Triage")
    parser.add_argument(
        "--mode",
        choices=["heuristic", "llm_no_rag", "llm_rag", "rule_b2", "compare", "all"],
        default="heuristic",
        help="Execution mode (default: heuristic)"
    )
    parser.add_argument("--model", default="llama3:8b", help="Ollama model name (default: llama3:8b)")
    parser.add_argument("--runs", type=int, default=1, help="Number of repeated runs to calculate variance (default: 1)")
    parser.add_argument("--ablation-suite", action="store_true", help="Run the ablation suite (all 5 configurations, or only those given with --config)")
    parser.add_argument("--include-severity", action="store_true", help="Include severity/risk in prompt and heuristic (default: False)")
    parser.add_argument("--no-enrichment", action="store_true", help="Disable Stage 1 enrichment")
    parser.add_argument("--no-sanitize", action="store_true", help="Disable benchmark label-leakage sanitization (not recommended)")
    parser.add_argument("--ground-truth", default="data/ground_truth.jsonl", help="Path to ground truth dataset")
    parser.add_argument("--results-dir", default="evaluation/results", help="Directory for output results")
    parser.add_argument("--split", choices=list(SPLITS), default=None,
                        help="Only evaluate ground-truth rows with this split value. Holdout needs FREEZE_COMMIT set.")
    parser.add_argument(
        "--fact-finding-mode",
        choices=list(FACT_FINDING_MODES),
        default="deterministic",
        help="Stage 1 mode: deterministic enrichment (default) or agentic LLM tool-calling investigation. "
             "With --ablation-suite, 'agentic' adds a 6th configuration instead of replacing the others.",
    )
    parser.add_argument("--max-investigation-steps", type=int, default=5,
                        help="Tool-call budget per alert in agentic mode (default: 5)")
    parser.add_argument("--config", action="append", choices=ABLATION_CONFIG_IDS, metavar="CONFIG_ID",
                        help="With --ablation-suite: run only this configuration (repeatable). "
                             f"Choices: {', '.join(ABLATION_CONFIG_IDS)}")
    resume_group = parser.add_mutually_exclusive_group()
    resume_group.add_argument("--resume", action="store_true",
                              help="Continue an unfinished multi-run/ablation file (settings must match)")
    resume_group.add_argument("--fresh", action="store_true",
                              help="Discard an unfinished multi-run/ablation file and start over")
    parser.add_argument("--seed-base", type=int, default=None,
                        help="Multi-run/ablation: run i uses seed SEED_BASE+i-1 (distinct samples). "
                             "Default: every run uses seed 42, which only shows reproducibility.")
    parser.add_argument("--align-benign-fields", action="store_true",
                        help="Format-confound test (ADR-015): strip from hand-written samples the fields the "
                             "lab's raw alert of the same Sysmon event does not carry")
    parser.add_argument("--merge", action="store_true",
                        help="Only rebuild ablation_study_summary.{md,json} from the finished ablation_<config>.json files")
    args = parser.parse_args()
    if args.config and not args.ablation_suite:
        parser.error("--config requires --ablation-suite")
    ff = dict(fact_finding_mode=args.fact_finding_mode, max_investigation_steps=args.max_investigation_steps)

    enable_enrichment = not args.no_enrichment
    sanitize = not args.no_sanitize

    def fmt(m: Dict[str, Any]) -> str:
        return (
            f"P={m['precision']} R={m['recall']} F1={m['f1_score']} kappa={m['cohens_kappa']} | "
            f"coverage={m['coverage']} recall_strict={m['recall_strict']} unknown={m['unknown_count']} "
            f"llm_fallbacks={m['heuristic_fallback_count']} errors={m['error_fallback_count']} | "
            f"latency={m['mean_latency_ms']}ms"
        )

    if args.merge:
        summary = ReplayHarness.merge_ablation_results(os.path.join(args.results_dir, "ablation"))
        print(f"\n[+] Merged {len(summary['suite_results'])} finished configuration(s). "
              f"Missing: {summary['missing_configs'] or 'none'}. Unfinished: {summary['incomplete_configs'] or 'none'}.")
    elif args.ablation_suite:
        summary = ReplayHarness.run_full_ablation_suite(
            model_name=args.model,
            runs=args.runs if args.runs > 1 else 5,
            include_severity=args.include_severity,
            ground_truth_path=args.ground_truth,
            results_dir=os.path.join(args.results_dir, "ablation"),
            sanitize_label_leakage=sanitize,
            include_agentic=args.fact_finding_mode == "agentic",
            max_investigation_steps=args.max_investigation_steps,
            config_ids=args.config,
            resume=args.resume,
            fresh=args.fresh,
            split=args.split,
            seed_base=args.seed_base,
            align_flat_fields=args.align_benign_fields,
        )
        print(f"\n[+] Ablation summary: {len(summary['suite_results'])} configuration(s) finished. "
              f"Missing: {summary['missing_configs'] or 'none'}.")
    elif args.runs > 1:
        ReplayHarness.run_multi_run_benchmark(
            mode=args.mode,
            model_name=args.model,
            runs=args.runs,
            enable_enrichment=enable_enrichment,
            include_severity=args.include_severity,
            ground_truth_path=args.ground_truth,
            results_dir=args.results_dir,
            sanitize_label_leakage=sanitize,
            resume=args.resume,
            fresh=args.fresh,
            split=args.split,
            seed_base=args.seed_base,
            align_flat_fields=args.align_benign_fields,
            **ff,
        )
    elif args.mode in ("compare", "all"):
        modes = ["heuristic", "llm_no_rag", "llm_rag"] if args.mode == "all" else ["heuristic", "llm_rag"]
        res = ReplayHarness.run_comparative_benchmark(
            modes=modes,
            model_name=args.model,
            ground_truth_path=args.ground_truth,
            results_dir=args.results_dir,
            enable_enrichment=enable_enrichment,
            include_severity=args.include_severity,
            sanitize_label_leakage=sanitize,
            split=args.split,
            **ff,
        )
        print(f"\n[+] Benchmark finished across {len(modes)} modes.")
        for mode, m in res["metrics_comparison"].items():
            print(f"  [{mode.upper()}] all:       {fmt(m)}")
            print(f"  [{mode.upper()}] realistic: {fmt(res['metrics_comparison_realistic_only'][mode])}")
    else:
        harness = ReplayHarness.create_for_mode(
            mode=args.mode,
            model_name=args.model,
            enable_enrichment=enable_enrichment,
            include_severity=args.include_severity,
            sanitize_label_leakage=sanitize,
            results_dir=args.results_dir,
            **ff,
        )
        report = harness.run_ground_truth_eval(ground_truth_path=args.ground_truth, save_results=True,
                                              split=args.split)
        print(f"\n[+] Run complete for mode [{args.mode.upper()}]:")
        print(f"    - Total: {report['total_alerts']} | Matches: {report['matches']} | Mismatches: {report['mismatches']}")
        print(f"    - All alerts:     {fmt(report['metrics'])}")
        print(f"    - Realistic only: {fmt(report['metrics_realistic_only'])} "
              f"(excluded: {', '.join(report['excluded_unrealistic_alerts']) or 'none'})")
        if report.get("fact_finding_mode") == "agentic":
            print(f"    - Agentic Stage 1: {report.get('agent_alerts_with_data', 0)}/{report['total_alerts']} alerts "
                  f"had Elastic data, {report.get('agent_mean_tool_calls', 0)} tool calls/alert, "
                  f"{report.get('agent_tool_errors', 0)} query errors")


if __name__ == "__main__":
    main()
