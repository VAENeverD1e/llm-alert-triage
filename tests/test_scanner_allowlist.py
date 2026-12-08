"""
PB-T1046 authorized-scanner allowlist: parsed from the playbook, checked
per condition on real IPs, surfaced to Stage 2 as facts (never a verdict),
and usable in benchmark runs where the alert only carries pseudonymized IPs.
"""
import json

from agent.fact_finding.collector import FactFindingAgent
from agent.orchestrator import TriageOrchestrator
from agent.schemas.triage_schema import NetworkContext, NormalizedAlert
from evaluation.pseudonymized_elastic import PseudonymizedElasticClient
from evaluation.replay_harness import ReplayHarness
from integrations.scanner_allowlist import ScannerAllowlist, format_allowlist_evidence

PLAYBOOK = "playbooks/PB-T1046-network-scan.md"
IN_WINDOW = "2026-12-05T14:00:00Z"     # Sat 14:00 UTC
OFF_HOURS = "2026-12-05T03:12:00Z"     # Sat 03:12 UTC


class Resolver:
    def __init__(self, host):
        self.host, self.calls = host, []

    def resolve_host_from_ip(self, ip):
        self.calls.append(ip)
        return self.host


def _allowlist(host=None):
    return ScannerAllowlist.from_playbook(PLAYBOOK, host_resolver=Resolver(host) if host else None)


def test_the_real_playbook_table_parses():
    entries = _allowlist().entries
    assert [e.scanner for e in entries] == ["Inventory scan (nmap, cron)", "Health-check script",
                                            "DB audit (nmap -sT), CR-2026-1208"]
    assert all(not e.parse_errors for e in entries)
    inventory, health, audit = entries
    assert inventory.window == (set(range(7)), 12 * 60, 16 * 60 + 30) and inventory.ports == [(1, 1024), (1433, 1433), (1521, 1521), (3306, 3306), (5432, 5432), (5800, 5800)]
    assert health.always and health.ports == [(445, 445), (3389, 3389)]
    assert audit.window == ({1}, 15 * 60 + 45, 16 * 60) and audit.ports == [(22, 22), (1433, 1433), (3306, 3306), (5432, 5432)]


def test_victim_is_authorized_only_inside_its_change_ticket():
    # outside the CR window or ports: allowlisted source, but nothing is cleared
    for ts, port in ((IN_WINDOW, 80), ("2026-12-08T15:41:35Z", 1433), ("2026-12-08T15:50:22Z", 8080)):
        r = _allowlist("desktop-thonlnr").evaluate("192.168.75.12", "192.168.75.11", port, ts)
        assert r["source_allowlisted"] is True and r["all_conditions_met"] is False
    ok = _allowlist("desktop-thonlnr").evaluate("192.168.75.12", "192.168.75.11", 3306, "2026-12-08T15:50:22Z")
    assert ok["scanner"].endswith("CR-2026-1208") and ok["all_conditions_met"] is True
    # any other host is simply not on the list
    r = _allowlist().evaluate("192.168.75.13", "192.168.75.11", 80, IN_WINDOW)
    assert r == {"source_allowlisted": False}
    assert "NOT on the authorized scanner allowlist" in format_allowlist_evidence(r)


def test_inventory_scan_in_window_meets_every_condition():
    r = _allowlist("elk-siem").evaluate("192.168.75.11", "192.168.75.12", 80, IN_WINDOW)
    assert r["scanner"].startswith("Inventory") and r["all_conditions_met"] is True
    assert r["matching_rows"] == 2


def test_allowlisted_source_off_hours_or_out_of_scope_is_not_cleared():
    off = _allowlist("elk-siem").evaluate("192.168.75.11", "192.168.75.12", 80, OFF_HOURS)
    assert off["source_allowlisted"] is True
    assert off["within_window"] is False and off["all_conditions_met"] is False

    winrm = _allowlist("elk-siem").evaluate("192.168.75.11", "192.168.75.12", 5985, IN_WINDOW)
    assert winrm["port_in_scope"] is False and winrm["all_conditions_met"] is False
    line = format_allowlist_evidence(winrm)
    assert "Destination port 5985 within allowed ports" in line and line.endswith("conditions met: no.")


def test_health_check_is_authorized_around_the_clock_only_for_its_scope():
    ok = _allowlist("elk-siem").evaluate("192.168.75.11", "192.168.75.12", 445, OFF_HOURS)
    assert ok["scanner"] == "Health-check script" and ok["all_conditions_met"] is True
    other_target = _allowlist("elk-siem").evaluate("192.168.75.11", "192.168.75.20", 445, OFF_HOURS)
    assert other_target["all_conditions_met"] is False


def test_wrong_or_unknown_hostname():
    spoof = _allowlist("desktop-5kcmks9").evaluate("192.168.75.11", "192.168.75.12", 80, IN_WINDOW)
    assert spoof["hostname_matches"] is False and spoof["all_conditions_met"] is False
    unknown = _allowlist().evaluate("192.168.75.11", "192.168.75.12", 80, IN_WINDOW)
    assert unknown["hostname_matches"] is None and unknown["all_conditions_met"] is None
    assert "Source hostname matches: unknown" in format_allowlist_evidence(unknown)
    assert "conditions met: unknown." in format_allowlist_evidence(unknown)


def test_window_formats():
    table = """### Authorized scanners / monitoring
| Scanner | Source IP | Hostname | Owner | Allowed window (UTC) | Allowed targets | Allowed ports |
|---|---|---|---|---|---|---|
| Night | 10.0.0.0/24 | | SecOps | Mon-Fri 22:00–02:00 | any | any |
| Bad | 10.1.0.1 | | SecOps | whenever | nope | 1-x |
"""
    night, bad = ScannerAllowlist.parse_table(table)
    al = ScannerAllowlist([night, bad])
    assert al.evaluate("10.0.0.5", None, None, "2026-12-04T23:00:00Z")["within_window"] is True   # Fri 23:00
    assert al.evaluate("10.0.0.5", None, None, "2026-12-05T01:00:00Z")["within_window"] is True   # Sat 01:00, Fri window
    assert al.evaluate("10.0.0.5", None, None, "2026-12-06T23:00:00Z")["within_window"] is False  # Sun 23:00
    assert len(bad.parse_errors) == 3
    r = al.evaluate("10.1.0.1", "10.2.0.1", 22, IN_WINDOW)
    assert r["within_window"] is None and r["destination_in_scope"] is None and r["port_in_scope"] is None


def _scan_alert(src, dst, port, ts, rule_id="T1046"):
    return NormalizedAlert(alert_id="S", rule_id=rule_id, rule_name="ET SCAN", timestamp=ts,
                           telemetry_source="suricata", host_name="h",
                           network_context=NetworkContext(source_ip=src, destination_ip=dst, destination_port=port))


def test_collector_adds_the_fact_only_for_t1046_with_enrichment():
    agent = FactFindingAgent(scanner_allowlist=_allowlist("elk-siem"))
    facts = agent.process(_scan_alert("192.168.75.11", "192.168.75.12", 80, IN_WINDOW))
    assert any("allowlisted as 'Inventory scan (nmap, cron)'" in e for e in facts.evidence_extracted)

    c2 = agent.process(_scan_alert("192.168.75.12", "192.168.75.11", 8080, IN_WINDOW, rule_id="T1071.001"))
    assert not any("Authorized-scanner" in e for e in c2.evidence_extracted)

    off = FactFindingAgent(scanner_allowlist=_allowlist(), enable_enrichment=False)
    assert not any("Authorized-scanner" in e
                   for e in off.process(_scan_alert("192.168.75.11", "192.168.75.12", 80, IN_WINDOW)).evidence_extracted)


def test_orchestrator_loads_the_playbook_allowlist_by_default():
    orch = TriageOrchestrator.create_default(use_ollama=False, playbooks_dir="./playbooks")
    assert orch.fact_finder.scanner_allowlist is not None
    no_enrich = TriageOrchestrator.create_default(use_ollama=False, enable_enrichment=False)
    assert no_enrich.fact_finder.scanner_allowlist is None


class PromptCapture:
    def __init__(self):
        self.prompts = []

    def generate(self, prompt, **kwargs):
        self.prompts.append(prompt)
        return json.dumps({"decision": "CLOSE", "confidence_score": 0.9, "reasoning": "r",
                           "mitre_attack_techniques": ["T1046"], "risk_factors": ["x"]})


def test_benchmark_checks_real_ips_while_the_llm_sees_pseudonyms(tmp_path):
    alert_file = tmp_path / "scan.json"
    alert_file.write_text(json.dumps({
        "alert_id": "BNG-SCAN", "rule_id": "T1046", "rule_name": "ET SCAN Nmap", "timestamp": IN_WINDOW,
        "telemetry_source": "suricata", "host_name": "elk-siem",
        "network_context": {"source_ip": "192.168.75.11", "destination_ip": "192.168.75.12", "destination_port": 80},
    }))
    gt = tmp_path / "gt.jsonl"
    gt.write_text(json.dumps({"alert_id": "BNG-SCAN", "file_path": str(alert_file),
                              "technique_id": "T1046", "expected_verdict": "Close"}) + "\n")

    resolver = Resolver("elk-siem")
    proxy = PseudonymizedElasticClient(ScannerAllowlist.from_playbook(PLAYBOOK, host_resolver=resolver))
    llm = PromptCapture()
    orch = TriageOrchestrator(ollama_client=llm, scanner_allowlist=proxy)
    harness = ReplayHarness(orchestrator=orch, mode="llm_rag", results_dir=str(tmp_path / "r"))
    harness.allowlist_proxy = proxy
    report = harness.run_ground_truth_eval(ground_truth_path=str(gt), save_results=False)

    assert resolver.calls == ["192.168.75.11"]                       # checked on the real IP
    prompt = llm.prompts[0]
    assert "192.168.75." not in prompt and "elk-siem" not in prompt  # nothing real reaches the LLM
    assert "allowlisted as 'Inventory scan (nmap, cron)'" in prompt
    assert "conditions met: yes" in prompt
    assert report["results"][0]["actual"] == "Close"
