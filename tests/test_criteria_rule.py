"""
ADR-020: the Stage 2 instructions state how the playbook's TP/FP lists combine.
The rule is on by default; full_pipeline_no_rule keeps the prompt as it was before.
"""
import re

from agent.verdict.evaluator import CRITERIA_RULE, VerdictAgent
from evaluation import replay_harness
from evaluation.replay_harness import ABLATION_CONFIGS, ReplayHarness
from tests.test_rule_baseline_b2 import facts, scan

OLD_INSTRUCTIONS = """### TRIAGE INSTRUCTIONS:
1. Cross-reference the alert telemetry and investigation findings with the Playbook's TP vs FP criteria.
2. Determine whether this alert should be ESCALATED or CLOSED.
3. Base every claim only on the data above. Do not invent threat intelligence, business hours, or context that is not present.
4. Provide your reasoning, your own confidence score (0.0 to 1.0), and the specific risk factors you observed.
"""


class FakeLLM:
    def __init__(self):
        self.prompts = []

    def generate(self, prompt, **_):
        self.prompts.append(prompt)
        return '{"decision": "ESCALATE", "confidence_score": 0.9, "reasoning": "r", "risk_factors": ["x"]}'


def _prompt(**kw):
    llm = FakeLLM()
    VerdictAgent(ollama_client=llm, **kw).process(scan(445), facts())
    return llm.prompts[0]


def test_rule_is_in_the_prompt_by_default_as_step_two():
    prompt = _prompt()
    assert f"2. {CRITERIA_RULE}" in prompt
    assert "5. Provide your reasoning" in prompt


def test_without_the_rule_the_instructions_are_unchanged():
    assert OLD_INSTRUCTIONS in _prompt(criteria_rule=False)


def test_rule_names_no_technique_alert_or_answer_label():
    assert not re.search(r"T1\d{3}|ATK|BNG|nmap|schtasks|NightlyBackup|window", CRITERIA_RULE, re.I)


def test_ablation_config_without_rule_and_suite_passes_it(monkeypatch, tmp_path):
    cfg = {c["config_id"]: c for c in ABLATION_CONFIGS}
    assert cfg["full_pipeline_no_rule"]["criteria_rule"] is False and cfg["full_pipeline_no_rule"]["optional"]
    agentic = cfg["full_pipeline_agentic_no_rule"]
    assert agentic["criteria_rule"] is False and agentic["fact_finding_mode"] == "agentic" and agentic["optional"]
    assert "criteria_rule" in replay_harness._RESUME_KEYS

    seen = {}
    monkeypatch.setattr(ReplayHarness, "run_multi_run_benchmark",
                        classmethod(lambda cls, **kw: seen.setdefault(kw["config_meta"]["config_id"], kw["criteria_rule"])))
    monkeypatch.setattr(ReplayHarness, "merge_ablation_results", classmethod(lambda cls, d: {}))
    ReplayHarness.run_full_ablation_suite(config_ids=["full_pipeline", "full_pipeline_no_rule", "full_pipeline_agentic_no_rule"], results_dir=str(tmp_path))
    assert seen == {"full_pipeline": True, "full_pipeline_no_rule": False, "full_pipeline_agentic_no_rule": False}
