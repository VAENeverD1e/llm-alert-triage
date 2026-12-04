"""
Replay-harness support for the agentic Stage 1: --fact-finding-mode,
the identity map produced by label-leakage sanitization, and the
pseudonymizing Elastic client that lets enrichment query real identities
while the LLM only ever sees pseudonyms.
"""
import json

import pytest

from agent.orchestrator import TriageOrchestrator
from evaluation.pseudonymized_elastic import PseudonymizedElasticClient
from evaluation.replay_harness import ReplayHarness


class RecordingElastic:
    """Fake ElasticClient that records arguments and echoes real identities back."""

    def __init__(self):
        self.calls = []

    def get_process_creation_context(self, **kw):
        self.calls.append(("parent", kw))
        return None

    def resolve_host_from_ip(self, ip):
        self.calls.append(("resolve", ip))
        return "EVAL-HOST-01"

    def get_host_timeline(self, **kw):
        self.calls.append(("timeline", kw))
        return [{"timestamp": "2026-10-10T08:00:01Z", "event_code": "1", "action": "Process creation",
                 "process": "cmd.exe", "command_line": r"cmd /c dir \\EVAL-HOST-01\c$ /user:eval_user",
                 "target": None}]

    def get_user_logons(self, **kw):
        self.calls.append(("logons", kw))
        return []

    def get_child_processes(self, **kw):
        return []

    def get_network_connections(self, **kw):
        return []

    def ping(self):
        return True


class RoutingLLM:
    """Investigator prompts get tool actions; verdict prompts get a verdict."""

    def __init__(self, actions):
        self.actions = list(actions)
        self.prompts = []

    def generate(self, prompt, **kwargs):
        self.prompts.append(prompt)
        if "YOUR TURN" in prompt:
            return json.dumps(self.actions.pop(0) if self.actions else {"tool": "finish", "args": {}})
        return json.dumps({"decision": "ESCALATE", "confidence_score": 0.9, "reasoning": "r",
                           "mitre_attack_techniques": ["T1059.001"], "risk_factors": ["x"]})


def test_sanitize_with_identity_flat_alert():
    alert = {"alert_id": "A", "host_name": "real-host", "user_name": "alice",
             "network_context": {"source_ip": "192.168.1.5", "destination_ip": "8.8.8.8"}}
    sanitized, identity = ReplayHarness._sanitize_with_identity(alert)

    assert sanitized["host_name"] == "benchmark-host" and sanitized["user_name"] == "benchmark-user"
    assert identity["hosts"] == {"benchmark-host": "real-host"}
    assert identity["users"] == {"benchmark-user": "alice"}
    assert identity["ips"] == {"10.255.0.1": "192.168.1.5", "203.0.113.1": "8.8.8.8"}
    # the old API still returns only the sanitized alert
    assert ReplayHarness._sanitize_benchmark_alert(alert) == sanitized


def test_sanitize_with_identity_raw_kibana_alert_prefers_host_name():
    raw = {"_source": {"host": {"name": "desktop-thonlnr", "hostname": "DESKTOP-THONLNR"},
                       "agent": {"name": "agent-x"},
                       "user": {"name": "bob", "domain": "LAB"},
                       "source": {"ip": "192.168.75.11"}}}
    sanitized, identity = ReplayHarness._sanitize_with_identity(raw)

    assert sanitized["_source"]["host"]["name"] == "benchmark-host"
    assert identity["hosts"] == {"benchmark-host": "desktop-thonlnr"}
    assert identity["users"] == {"benchmark-user": "bob"}
    assert identity["ips"] == {"10.255.0.1": "192.168.75.11"}


def test_pseudonymized_client_translates_both_ways():
    inner = RecordingElastic()
    proxy = PseudonymizedElasticClient(inner)
    proxy.set_identity({"hosts": {"benchmark-host": "EVAL-HOST-01"},
                        "users": {"benchmark-user": "eval_user"},
                        "ips": {"10.255.0.1": "192.168.75.11"}})

    rows = proxy.get_host_timeline(host_name="benchmark-host", timestamp="t", window_minutes=5)
    assert inner.calls[-1][1]["host_name"] == "EVAL-HOST-01"
    assert rows[0]["command_line"] == r"cmd /c dir \\benchmark-host\c$ /user:benchmark-user"

    assert proxy.resolve_host_from_ip("10.255.0.1") == "benchmark-host"
    assert inner.calls[-1] == ("resolve", "192.168.75.11")
    assert proxy.ping() is True  # untouched methods pass through

    proxy.set_identity(None)
    proxy.get_user_logons(user_name="someone", timestamp="t")
    assert inner.calls[-1][1]["user_name"] == "someone"


def _gt(tmp_path):
    gt = tmp_path / "gt.jsonl"
    gt.write_text(json.dumps({"alert_id": "A", "technique_id": "T1059.001", "expected_verdict": "Escalate"}) + "\n")
    return str(gt)


def test_agentic_harness_queries_real_identity_and_reports_coverage(tmp_path):
    inner = RecordingElastic()
    proxy = PseudonymizedElasticClient(inner)
    llm = RoutingLLM([{"tool": "get_host_timeline", "args": {}}])
    orch = TriageOrchestrator(ollama_client=llm, elastic_client=proxy, fact_finding_mode="agentic")

    harness = ReplayHarness(orchestrator=orch, mode="llm_rag", fact_finding_mode="agentic",
                            results_dir=str(tmp_path / "r"))
    harness.elastic_proxy = proxy
    report = harness.run_ground_truth_eval(ground_truth_path=_gt(tmp_path), save_results=True)

    # Elastic saw the real host; the LLM never did
    assert ("timeline", {"host_name": "EVAL-HOST-01", "timestamp": "2026-10-10T08:00:00Z", "window_minutes": 5}) in inner.calls
    assert not any("EVAL-HOST-01" in p or "eval_user" in p for p in llm.prompts)
    assert any("benchmark-host" in p for p in llm.prompts)

    rec = report["results"][0]
    assert rec["fact_finding_mode"] == "agentic"
    assert rec["agent_tool_calls"] == 1 and rec["agent_tool_hits"] == 1
    assert report["mode"] == "llm_rag_agentic"
    assert report["agent_alerts_with_data"] == 1 and report["agent_data_coverage"] == 1.0
    assert (tmp_path / "r" / "eval_llm_rag_agentic_latest.json").exists()
    header = (tmp_path / "r" / "eval_llm_rag_agentic_summary.csv").read_text().splitlines()[0]
    assert "agent_tool_hits" in header


def test_zero_coverage_is_warned(tmp_path, caplog):
    class EmptyElastic(RecordingElastic):
        def get_host_timeline(self, **kw):
            return []

    llm = RoutingLLM([{"tool": "get_host_timeline", "args": {}}])
    orch = TriageOrchestrator(ollama_client=llm, elastic_client=EmptyElastic(), fact_finding_mode="agentic")
    harness = ReplayHarness(orchestrator=orch, mode="llm_rag", fact_finding_mode="agentic",
                            results_dir=str(tmp_path / "r"))
    with caplog.at_level("WARNING"):
        report = harness.run_ground_truth_eval(ground_truth_path=_gt(tmp_path), save_results=False)
    assert report["agent_alerts_with_data"] == 0
    assert "comparison with deterministic mode is not meaningful" in caplog.text


def test_deterministic_reports_have_no_agent_metrics(tmp_path):
    harness = ReplayHarness.create_for_mode(mode="heuristic", results_dir=str(tmp_path / "r"))
    report = harness.run_ground_truth_eval(ground_truth_path=_gt(tmp_path), save_results=False)
    assert report["mode"] == "heuristic"
    assert report["fact_finding_mode"] == "deterministic"
    assert "agent_data_coverage" not in report
    assert report["results"][0]["investigation_trace"] == []


def test_heuristic_mode_cannot_be_agentic(tmp_path):
    harness = ReplayHarness.create_for_mode(mode="heuristic", fact_finding_mode="agentic",
                                            results_dir=str(tmp_path / "r"))
    assert harness.orchestrator.fact_finding_mode == "deterministic"


def test_invalid_fact_finding_mode_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        ReplayHarness.create_for_mode(mode="heuristic", fact_finding_mode="magic", results_dir=str(tmp_path))


def test_multi_run_and_comparative_forward_the_mode(tmp_path, monkeypatch):
    captured = []
    original = ReplayHarness.create_for_mode.__func__

    def spy(cls, **kwargs):
        captured.append(kwargs)
        return original(cls, **kwargs)

    monkeypatch.setattr(ReplayHarness, "create_for_mode", classmethod(spy))
    gt = _gt(tmp_path)
    ReplayHarness.run_multi_run_benchmark(mode="heuristic", runs=1, ground_truth_path=gt,
                                          results_dir=str(tmp_path / "m"), fact_finding_mode="agentic",
                                          max_investigation_steps=3)
    ReplayHarness.run_comparative_benchmark(modes=["heuristic"], ground_truth_path=gt,
                                            results_dir=str(tmp_path / "c"), fact_finding_mode="agentic")
    assert [c["fact_finding_mode"] for c in captured] == ["agentic", "agentic"]
    assert captured[0]["max_investigation_steps"] == 3
    assert (tmp_path / "c" / "benchmark_comparison_agentic_latest.json").exists()
