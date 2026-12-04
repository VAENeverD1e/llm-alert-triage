"""
Tests for the T1053.005 pilot fixes: free-text identity scrubbing, Kibana URL removal,
the --split filter and the holdout guard.
"""
import json

import pytest

from evaluation.replay_harness import ReplayHarness, _guard_holdout


def _raw_alert():
    return {
        "_index": ".internal.alerts-security.alerts-default-000001",
        "_id": "abc",
        "_source": {
            "kibana.alert.workflow_status": "open",
            "kibana.alert.rule.meta.kibana_siem_app_url": "http://192.168.31.130:5601/app/security",
            "kibana.alert.rule.parameters": {
                "meta": {"kibana_siem_app_url": "http://192.168.31.130:5601/app/security"},
                "rule_id": "r1",
            },
            "host": {"name": "desktop-thonlnr", "hostname": "DESKTOP-THONLNR"},
            "user": {"name": "victim", "domain": "DESKTOP-THONLNR"},
            "source": {"ip": "192.168.75.12"},
            "process": {"working_directory": "C:\\Users\\victim\\AppData\\Local\\Temp\\"},
            "winlog": {"computer_name": "DESKTOP-THONLNR",
                       "event_data": {"ParentUser": "DESKTOP-THONLNR\\victim",
                                      "Other": "NT AUTHORITY\\SYSTEM"}},
            "message": "User: DESKTOP-THONLNR\\victim\nSourceIp: 192.168.75.12\nNotAnIp: 192.168.75.123",
        },
    }


def test_raw_sanitizer_scrubs_identities_in_free_text():
    sanitized, identity = ReplayHarness._sanitize_with_identity(_raw_alert())
    text = json.dumps(sanitized)
    for leak in ("victim", "thonlnr", "192.168.31.130", "workflow_", "kibana_siem_app_url"):
        assert leak.lower() not in text.lower(), leak

    src = sanitized["_source"]
    assert src["process"]["working_directory"] == "C:\\Users\\benchmark-user\\AppData\\Local\\Temp\\"
    assert src["winlog"]["event_data"]["ParentUser"] == "benchmark-host\\benchmark-user"
    assert src["winlog"]["event_data"]["Other"] == "NT AUTHORITY\\SYSTEM"
    assert "SourceIp: 10.255.0.1" in src["message"]
    assert "192.168.75.123" in src["message"]  # only exact IPs are replaced
    assert src["kibana.alert.rule.parameters"] == {"rule_id": "r1"}
    # enrichment still gets the real values
    assert identity["users"]["benchmark-user"] == "victim"
    assert identity["hosts"]["benchmark-host"] == "desktop-thonlnr"


def test_lsass_source_user_gets_its_own_pseudonym():
    """Event 10: winlog.user.name is SYSTEM, the real user is only in SourceUser."""
    alert = {"_source": {
        "host": {"name": "desktop-thonlnr"},
        "winlog": {"user": {"name": "SYSTEM"},
                   "event_data": {"SourceUser": "DESKTOP-THONLNR\\victim", "TargetUser": "NT AUTHORITY\\SYSTEM"}},
        "message": "SourceUser: DESKTOP-THONLNR\\victim\nTargetUser: NT AUTHORITY\\SYSTEM",
    }}
    sanitized, identity = ReplayHarness._sanitize_with_identity(alert)
    ev = sanitized["_source"]["winlog"]["event_data"]
    assert ev["SourceUser"] == "benchmark-source-user"
    assert ev["TargetUser"] == "NT AUTHORITY\\SYSTEM"
    assert identity["users"]["benchmark-source-user"] == "DESKTOP-THONLNR\\victim"
    assert "victim" not in json.dumps(sanitized).lower()


def test_holdout_guard(monkeypatch):
    monkeypatch.delenv("FREEZE_COMMIT", raising=False)
    _guard_holdout("data/ground_truth_dev.jsonl", None)
    _guard_holdout("data/ground_truth.jsonl", "dev")
    with pytest.raises(RuntimeError):
        _guard_holdout("data/ground_truth_holdout.jsonl", None)
    with pytest.raises(RuntimeError):
        _guard_holdout("data/ground_truth.jsonl", "holdout")
    monkeypatch.setenv("FREEZE_COMMIT", "abc1234")
    _guard_holdout("data/ground_truth_holdout.jsonl", "holdout")


def test_split_filter_keeps_only_matching_rows(tmp_path, monkeypatch):
    monkeypatch.delenv("ELASTIC_URL", raising=False)
    gt = tmp_path / "gt.jsonl"
    rows = [
        {"alert_id": "A", "technique_id": "T1053.005", "expected_verdict": "Escalate", "split": "dev"},
        {"alert_id": "B", "technique_id": "T1053.005", "expected_verdict": "Close", "split": "holdout"},
        {"alert_id": "C", "technique_id": "T1046", "expected_verdict": "Close", "split": "dev"},
    ]
    gt.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    harness = ReplayHarness.create_for_mode(mode="heuristic", results_dir=str(tmp_path / "res"))

    report = harness.run_ground_truth_eval(str(gt), save_results=False, split="dev")

    assert [r["alert_id"] for r in report["results"]] == ["A", "C"]
    assert report["split"] == "dev"
    assert set(report["metrics_by_technique"]) == {"T1046", "T1053.005"}
    assert report["metrics_by_technique"]["T1053.005"]["total"] == 1
    with pytest.raises(RuntimeError):
        harness.run_ground_truth_eval(str(gt), save_results=False, split="holdout")
