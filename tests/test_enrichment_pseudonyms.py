"""
ADR-019: identities and lab artifacts that only enrichment results contain are
pseudonymized/scrubbed like those in the alert, and the agentic Stage 1 is offered
only the tools and values that exist for the alert. No Elastic or Ollama needed.
"""
import json

from agent.fact_finding.agentic import AgenticFactFindingAgent
from agent.schemas.triage_schema import NetworkContext, NormalizedAlert
from evaluation.pseudonymized_elastic import PseudonymizedElasticClient
from evaluation.replay_harness import ReplayHarness

TS = "2026-12-08T15:24:00.000Z"


class RecordingElastic:
    """Returns canned real-world values and records the arguments it receives."""

    def __init__(self):
        self.calls = []

    def resolve_host_from_ip(self, ip):
        self.calls.append(("resolve", ip))
        return "desktop-thonlnr"

    def get_child_processes(self, **kw):
        self.calls.append(("children", kw))
        return [{
            "timestamp": TS, "name": "git.exe",
            "command_line": r"git.exe -C C:\AtomicRedTeam\atomics pull",
            "entity_id": "{c}", "user": "DESKTOP-THONLNR\\huy",
        }, {
            "timestamp": TS, "name": "svchost.exe", "command_line": "svchost.exe -k netsvcs",
            "entity_id": "{s}", "user": "NT AUTHORITY\\SYSTEM",
        }]

    def get_network_connections(self, **kw):
        self.calls.append(("network", kw))
        return [{"timestamp": TS, "process": "sqlservr.exe", "source": "192.168.75.12:51000",
                 "destination_ip": "192.168.75.1", "destination_port": 53, "transport": "udp"},
                {"timestamp": TS, "process": "x.exe", "source": "127.0.0.1:1",
                 "destination_ip": "192.168.75.11", "destination_port": 1433, "transport": "tcp"}]


def _proxy(**kw):
    proxy = PseudonymizedElasticClient(RecordingElastic(), **kw)
    proxy.set_identity({"hosts": {"benchmark-host": "elk-siem"},
                        "ips": {"10.255.0.1": "192.168.75.12", "10.255.0.2": "192.168.75.11"}})
    return proxy


def test_unknown_resolved_host_gets_a_pseudonym_that_maps_back():
    proxy = _proxy(register_unknown=True)
    assert proxy.resolve_host_from_ip("10.255.0.1") == "benchmark-host-2"
    assert proxy.inner.calls[-1] == ("resolve", "192.168.75.12")

    proxy.get_network_connections(host_name="benchmark-host-2", timestamp=TS)
    assert proxy.inner.calls[-1][1]["host_name"] == "desktop-thonlnr"


def test_rows_lose_real_hosts_users_and_ips_but_keep_builtins():
    proxy = _proxy(register_unknown=True, keep_user=ReplayHarness._is_generic_account)
    text = json.dumps(proxy.get_child_processes(host_name="benchmark-host", timestamp=TS)
                      + proxy.get_network_connections(host_name="benchmark-host", timestamp=TS))
    for real in ("thonlnr", "huy", "192.168.75"):
        assert real not in text.lower()
    assert "NT AUTHORITY\\\\SYSTEM" in text
    assert "127.0.0.1" in text
    # Known IPs keep the alert's pseudonym; 192.168.75.1 is not matched inside .12 or .11.
    assert "10.255.0.1:51000" in text and '"destination_ip": "10.255.0.2"' in text
    assert '"destination_ip": "10.255.0.3"' in text


def test_lab_artifacts_in_results_are_scrubbed():
    proxy = _proxy(register_unknown=True, scrub=ReplayHarness._scrub_lab_artifacts)
    text = json.dumps(proxy.get_child_processes(host_name="benchmark-host", timestamp=TS))
    assert "atomic" not in text.lower()


def test_default_proxy_is_unchanged_pass_through_for_unknown_values():
    proxy = _proxy()
    assert proxy.resolve_host_from_ip("10.255.0.1") == "desktop-thonlnr"


def test_harness_elastic_proxy_registers_unknowns_and_scrubs():
    harness = ReplayHarness(orchestrator=object(), mode="llm_rag", elastic_url="http://127.0.0.1:9")
    assert harness.elastic_proxy.register_unknown is True
    assert harness.elastic_proxy.scrub is not None


# ── agentic Stage 1 on an alert without a process (Suricata) ────────────────

class ScriptedLLM:
    def __init__(self, answers):
        self.answers = list(answers)
        self.prompts = []

    def generate(self, prompt, **kwargs):
        self.prompts.append(prompt)
        if not self.answers:
            return json.dumps({"tool": "finish", "args": {}})
        return json.dumps(self.answers.pop(0))


class FakeElastic:
    def __init__(self):
        self.calls = []

    def resolve_host_from_ip(self, ip):
        self.calls.append(("resolve", ip))
        return "benchmark-host-2"

    def get_network_connections(self, **kw):
        self.calls.append(("network", kw))
        return []

    def get_host_timeline(self, **kw):
        self.calls.append(("timeline", kw))
        return []


def _suricata_alert():
    return NormalizedAlert(
        alert_id="A-S", rule_id="T1046", rule_name="Port scan", timestamp=TS,
        telemetry_source="suricata",
        network_context=NetworkContext(source_ip="10.255.0.1", destination_ip="10.255.0.2",
                                       destination_port=1433, protocol="tcp"),
    )


def test_suricata_alert_is_not_offered_process_tools_or_empty_values():
    llm = ScriptedLLM([])
    AgenticFactFindingAgent(llm, FakeElastic(), max_steps=3).process(_suricata_alert())
    prompt = llm.prompts[0]
    tools = prompt.split("### ALLOWED VALUES")[0]
    assert "get_parent_process" not in tools and "get_child_processes" not in tools
    assert "get_network_connections" in tools and "resolve_host_from_ip" in tools
    assert '"entity_id"' not in prompt and '"user_name"' not in prompt


def test_list_and_empty_arguments_are_normalized_not_rejected():
    es = FakeElastic()
    llm = ScriptedLLM([{"reason": "r", "tool": "get_network_connections",
                        "args": {"host_name": ["benchmark-host-2"], "entity_id": {}, "window_minutes": 30}}])
    facts = AgenticFactFindingAgent(llm, es, max_steps=3).process(_suricata_alert())
    step = facts.investigation_trace[0]
    assert step["status"] == "empty"
    network = [kw for name, kw in es.calls if name == "network"][0]
    assert network["host_name"] == "benchmark-host-2" and network["entity_id"] is None


def test_list_with_several_values_is_still_invalid():
    es = FakeElastic()
    llm = ScriptedLLM([{"tool": "get_host_timeline", "args": {"host_name": ["a", "b"]}}])
    facts = AgenticFactFindingAgent(llm, es, max_steps=2).process(_suricata_alert())
    assert facts.investigation_trace[0]["status"] == "invalid"
