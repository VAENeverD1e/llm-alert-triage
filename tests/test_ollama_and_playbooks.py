import pytest
from integrations.ollama_client import OllamaClient
from integrations.playbook_retriever import PlaybookRetriever


def test_ollama_client_offline_fallback():
    # Target port that won't connect immediately to test graceful fallback
    client = OllamaClient(base_url="http://localhost:11434", model_name="llama3:8b", timeout=1.0)
    assert isinstance(client.is_alive(), bool)
    
    # Text fallback
    resp = client.generate("test prompt", fallback_mock=True)
    assert resp is not None
    assert len(resp) > 0

    # JSON fallback
    json_resp = client.generate("test json prompt", json_format=True, fallback_mock=True)
    assert "decision" in json_resp
    assert "ESCALATE" in json_resp


def test_playbook_retriever_loading():
    retriever = PlaybookRetriever(playbooks_dir="./playbooks")
    
    # Test techniques mapped from real playbooks
    pb_lsass = retriever.get_playbook("T1003.001")
    assert pb_lsass is not None
    assert "LSASS Memory Dump" in pb_lsass

    pb_ps = retriever.get_playbook("T1059.001")
    assert pb_ps is not None
    assert "PowerShell" in pb_ps

    pb_net = retriever.get_playbook("T1046")
    assert pb_net is not None
    assert "Network Service Discovery" in pb_net

    # Test rule name lookup
    pb_by_rule = retriever.get_playbook("LSASS Memory Access")
    assert pb_by_rule is not None
    assert "T1003.001" in pb_by_rule


def test_tp_and_fp_criteria_reach_the_verdict_prompt_in_full():
    """The verdict prompt keeps only the first 1500 characters of a playbook's
    "TP vs FP escalation criteria" section (agent/verdict/evaluator.py). Both
    criteria lists must fit inside that cut, or the model never sees them."""
    import glob
    import re

    for path in glob.glob("playbooks/PB-*.md"):
        text = open(path, encoding="utf-8").read()
        m = re.search(r"(## TP vs FP escalation criteria.*)", text, re.DOTALL)
        assert m, path
        section = m.group(1).split("## Containment")[0].strip()
        sent = section[:1500]
        fp_heading = re.search(r"\*\*Treat as FALSE POSITIVE[^*]*\*\*", section)
        assert fp_heading, path
        end_of_fp = section.find("**Escalate immediately", fp_heading.end())
        assert 0 < end_of_fp <= len(sent), f"{path}: FP criteria cut off by the 1500-character prompt limit"


def test_lsass_criteria_treat_memory_read_as_the_dumping_primitive():
    text = open("playbooks/PB-T1003.001-lsass-dump.md", encoding="utf-8").read()
    criteria = text.split("## TP vs FP escalation criteria")[1].split("## Containment")[0]
    assert "PROCESS_VM_READ" in criteria
    assert "read-only" not in criteria
    assert "non-administrative" not in criteria
