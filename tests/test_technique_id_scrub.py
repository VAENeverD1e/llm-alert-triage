"""
Tests for ADR-013: technique-ID tokens (T1053_005_OnLogon...) are scrubbed at replay time,
outside the rule-definition paths, and the pipeline's technique key is unchanged.
"""
import json
import re

import pytest

from agent.schemas.triage_schema import NormalizedAlert
from evaluation.replay_harness import ReplayHarness

R03_FILES = [
    "data/attack_scenarios/attack_T1053.005_r03_schtasks_startup.json",
    "data/attack_scenarios/attack_T1053.005_r03_schtasks_startup_2.json",
]
BENIGN_FILE = "data/benign_scenarios/benign_T1053.005_b04_schtasks_logrotate.json"

TECHNIQUE_ID = re.compile(r"(?<![A-Za-z0-9])T1\d{3}(?:[._]\d{3})?", re.I)
KEEP = ReplayHarness._TECHNIQUE_ID_KEEP_PATHS


def _load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _tokens_outside_rule_paths(doc, path=""):
    """Every technique-ID token found outside the rule-definition paths."""
    if any(k in path for k in KEEP):
        return []
    if isinstance(doc, str):
        return [(path, m.group(0)) for m in TECHNIQUE_ID.finditer(doc)]
    if isinstance(doc, dict):
        return [h for k, v in doc.items() for h in _tokens_outside_rule_paths(v, f"{path}.{k}")]
    if isinstance(doc, list):
        return [h for i, v in enumerate(doc) for h in _tokens_outside_rule_paths(v, f"{path}[{i}]")]
    return []


@pytest.mark.parametrize("path", R03_FILES)
def test_r03_has_no_technique_id_after_sanitizing(path):
    raw = _load(path)
    assert _tokens_outside_rule_paths(raw), "fixture no longer contains the token this test guards against"

    sanitized = ReplayHarness._sanitize_benchmark_alert(raw)

    assert _tokens_outside_rule_paths(sanitized) == []
    src, orig = sanitized["_source"], raw["_source"]
    # only the token changed: the command line is the original with T1053_005 -> Job
    assert src["process"]["command_line"] == orig["process"]["command_line"].replace("T1053_005", "Job")
    assert "Job_On" in src["process"]["command_line"]
    # the file content that was passed in is untouched (sanitizing works on a copy)
    assert "T1053_005" in json.dumps(raw)


@pytest.mark.parametrize("path", R03_FILES)
def test_rule_threat_block_and_pipeline_technique_id_are_unchanged(path):
    raw = _load(path)
    sanitized = ReplayHarness._sanitize_benchmark_alert(raw)
    src, orig = sanitized["_source"], raw["_source"]

    assert src["kibana.alert.rule.threat"] == orig["kibana.alert.rule.threat"]
    assert src["kibana.alert.rule.parameters"]["threat"] == orig["kibana.alert.rule.parameters"]["threat"]
    threat = json.dumps(src["kibana.alert.rule.threat"])
    assert "T1053" in threat and "T1053.005" in threat

    assert NormalizedAlert.from_raw_alert(sanitized).rule_id == "T1053.005"
    assert NormalizedAlert.from_raw_alert(raw).rule_id == "T1053.005"


def test_benign_alert_is_unchanged_by_the_new_step(monkeypatch):
    raw = _load(BENIGN_FILE)
    assert _tokens_outside_rule_paths(raw) == []

    with_step = ReplayHarness._sanitize_benchmark_alert(raw)
    monkeypatch.setattr(ReplayHarness, "_scrub_technique_ids", classmethod(lambda cls, doc, path="": doc))
    without_step = ReplayHarness._sanitize_benchmark_alert(raw)

    assert json.dumps(with_step, sort_keys=True) == json.dumps(without_step, sort_keys=True)


def test_scrub_keeps_rule_paths_and_uses_one_fixed_word():
    doc = {
        "kibana.alert.rule.threat": [{"technique": [{"id": "T1053", "subtechnique": [{"id": "T1053.005"}]}]}],
        "kibana": {"alert": {"rule": {"parameters": {"threat": [{"technique": [{"id": "T1053"}]}]}},
                            "original_event": {"code": "T1053"}}},
        "process": {"command_line": 'schtasks /create /tn "T1053_005_OnLogon" /tr x.exe',
                    "args": ["C:\\atomics\\T1055.001\\src\\T1055.001.dll", "t1046"]},
        "message": "Task T1053.005 and T1053 ... T10531 and AT1053 stay",
    }
    out = ReplayHarness._scrub_technique_ids(json.loads(json.dumps(doc)))

    assert out["kibana.alert.rule.threat"] == doc["kibana.alert.rule.threat"]
    assert out["kibana"] == doc["kibana"]
    assert out["process"]["command_line"] == 'schtasks /create /tn "Job_OnLogon" /tr x.exe'
    assert out["process"]["args"] == ["C:\\atomics\\Job\\src\\Job.dll", "Job"]
    assert out["message"] == "Task Job and Job ... Job1 and AT1053 stay"
