"""
Running the ablation one configuration at a time: per-config files,
progress saved after every run, --resume / --fresh, and merging the
finished configurations into one summary. Uses the heuristic mode and a
tiny inline dataset, so no LLM or Elasticsearch is needed.
"""
import json

import pytest

from evaluation.replay_harness import ABLATION_CONFIG_IDS, ReplayHarness


@pytest.fixture
def gt(tmp_path):
    path = tmp_path / "gt.jsonl"
    path.write_text(
        json.dumps({"alert_id": "A", "technique_id": "T1059.001", "expected_verdict": "Close"}) + "\n"
        + json.dumps({"alert_id": "B", "technique_id": "T1003.001", "expected_verdict": "Escalate"}) + "\n"
    )
    return str(path)


def _crash_on_call(monkeypatch, crash_at):
    """Make the n-th harness evaluation raise, as if the machine died mid-run."""
    calls = {"n": 0}
    original = ReplayHarness.run_ground_truth_eval

    def flaky(self, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] == crash_at:
            raise KeyboardInterrupt("simulated crash")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(ReplayHarness, "run_ground_truth_eval", flaky)
    return calls


def _multi(gt, out, **kw):
    return ReplayHarness.run_multi_run_benchmark(
        mode="heuristic", runs=3, ground_truth_path=gt, results_dir=str(out.parent), output_path=str(out), **kw
    )


def test_progress_is_saved_after_each_run_and_resume_continues(tmp_path, gt, monkeypatch):
    out = tmp_path / "ablation_x.json"
    _crash_on_call(monkeypatch, crash_at=3)
    with pytest.raises(KeyboardInterrupt):
        _multi(gt, out)

    saved = json.loads(out.read_text())
    assert saved["status"] == "in_progress" and saved["runs_completed"] == 2
    assert not (tmp_path / "ablation_x.json.tmp").exists()

    monkeypatch.undo()
    calls = _crash_on_call(monkeypatch, crash_at=99)
    summary = _multi(gt, out, resume=True)
    assert calls["n"] == 1  # only the missing run was executed
    assert summary["status"] == "complete" and summary["runs_completed"] == 3
    assert [r["iteration"] for r in summary["individual_runs"]] == [1, 2, 3]
    assert summary["aggregate_metrics"]["num_runs"] == 3


def test_existing_files_are_never_overwritten_by_accident(tmp_path, gt, monkeypatch):
    out = tmp_path / "ablation_x.json"
    _crash_on_call(monkeypatch, crash_at=2)
    with pytest.raises(KeyboardInterrupt):
        _multi(gt, out)
    monkeypatch.undo()

    with pytest.raises(RuntimeError, match="--resume"):
        _multi(gt, out)                                    # unfinished
    _multi(gt, out, resume=True)
    with pytest.raises(RuntimeError, match="already holds a finished result"):
        _multi(gt, out)                                    # finished

    calls = _crash_on_call(monkeypatch, crash_at=99)
    assert _multi(gt, out, resume=True)["runs_completed"] == 3
    assert calls["n"] == 0                                 # finished config is skipped
    assert _multi(gt, out, fresh=True)["runs_completed"] == 3
    assert calls["n"] == 3                                 # --fresh reruns everything


def test_resume_refuses_different_settings_or_dataset(tmp_path, gt, monkeypatch):
    out = tmp_path / "ablation_x.json"
    _crash_on_call(monkeypatch, crash_at=2)
    with pytest.raises(KeyboardInterrupt):
        _multi(gt, out)
    monkeypatch.undo()

    with pytest.raises(RuntimeError, match="include_severity"):
        _multi(gt, out, resume=True, include_severity=True)
    with open(gt, "a") as f:
        f.write(json.dumps({"alert_id": "C", "technique_id": "T1046", "expected_verdict": "Escalate"}) + "\n")
    with pytest.raises(RuntimeError, match="ground_truth_sha256"):
        _multi(gt, out, resume=True)


def test_suite_runs_only_selected_configs_and_merge_reports_the_rest(tmp_path, gt):
    results = tmp_path / "ablation"
    summary = ReplayHarness.run_full_ablation_suite(
        runs=2, ground_truth_path=gt, results_dir=str(results), config_ids=["heuristic_baseline"],
    )
    assert (results / "ablation_heuristic_baseline.json").exists()
    assert list(summary["suite_results"]) == ["heuristic_baseline"]
    assert summary["suite_results"]["heuristic_baseline"]["runs"] == 1  # deterministic: single run
    assert summary["missing_configs"] == ["llm_zero_shot", "llm_enrich_only", "llm_rag_only", "full_pipeline"]

    md = (results / "ablation_study_summary.md").read_text(encoding="utf-8")
    assert "|---|---|---|" in md and "||" not in md.replace("| |", "")
    assert "Not run yet: llm_zero_shot" in md

    # an unfinished config is listed, not mixed into the table
    (results / "ablation_llm_zero_shot.json").write_text(json.dumps(
        {"status": "in_progress", "runs_completed": 2, "runs_requested": 5}))
    merged = ReplayHarness.merge_ablation_results(str(results))
    assert merged["incomplete_configs"] == {"llm_zero_shot": "2/5 runs"}
    assert "llm_zero_shot" not in merged["suite_results"]


def test_merge_flags_configs_run_on_different_datasets(tmp_path, gt):
    results = tmp_path / "ablation"
    ReplayHarness.run_full_ablation_suite(ground_truth_path=gt, results_dir=str(results),
                                          config_ids=["heuristic_baseline"])
    data = json.loads((results / "ablation_heuristic_baseline.json").read_text())
    data["config_id"], data["label"] = "full_pipeline", "Full Pipeline (Enrich + RAG)"
    data["settings"]["ground_truth_sha256"] = "different"
    (results / "ablation_full_pipeline.json").write_text(json.dumps(data))

    merged = ReplayHarness.merge_ablation_results(str(results))
    assert "ground_truth_sha256" in merged["inconsistent_settings"]
    assert "configurations differ in" in (results / "ablation_study_summary.md").read_text(encoding="utf-8")


def test_unknown_config_is_rejected(tmp_path, gt):
    with pytest.raises(ValueError, match="Unknown ablation config"):
        ReplayHarness.run_full_ablation_suite(ground_truth_path=gt, results_dir=str(tmp_path),
                                              config_ids=["nope"])
    assert "full_pipeline_agentic" in ABLATION_CONFIG_IDS


def test_enrichment_is_part_of_result_file_names(tmp_path, gt):
    ReplayHarness.run_multi_run_benchmark(mode="heuristic", runs=1, enable_enrichment=False,
                                          ground_truth_path=gt, results_dir=str(tmp_path))
    ReplayHarness.run_multi_run_benchmark(mode="heuristic", runs=1, enable_enrichment=True,
                                          ground_truth_path=gt, results_dir=str(tmp_path))
    assert (tmp_path / "eval_multirun_heuristic_noenrich_1runs.json").exists()
    assert (tmp_path / "eval_multirun_heuristic_1runs.json").exists()

    harness = ReplayHarness.create_for_mode(mode="heuristic", enable_enrichment=False, results_dir=str(tmp_path))
    harness.run_ground_truth_eval(ground_truth_path=gt, save_results=True)
    assert (tmp_path / "eval_heuristic_noenrich_latest.json").exists()


def test_merge_with_nothing_finished_leaves_existing_summary_alone(tmp_path):
    (tmp_path / "ablation_study_summary.md").write_text("old results")
    ReplayHarness.merge_ablation_results(str(tmp_path))
    assert (tmp_path / "ablation_study_summary.md").read_text() == "old results"


def test_heuristic_baseline_uses_enrichment():
    from evaluation.replay_harness import ABLATION_CONFIGS
    baseline = next(c for c in ABLATION_CONFIGS if c["config_id"] == "heuristic_baseline")
    assert baseline["enable_enrichment"] is True and baseline["mode"] == "heuristic"


def test_every_run_keeps_its_per_alert_decisions_and_provenance(tmp_path, gt):
    summary = _multi(gt, tmp_path / "ablation_x.json")
    for run in summary["individual_runs"]:
        assert [d["alert_id"] for d in run["decisions"]] == ["A", "B"]
        assert {"expected", "actual", "confidence", "verdict_source", "fallback_reason",
                "rule_would_fire"} <= set(run["decisions"][0])
    assert summary["provenance"]["git_commit"]
    assert "model_digest" in summary["provenance"]


def test_seed_base_gives_each_run_its_own_seed(tmp_path, gt, monkeypatch):
    seen = []
    original = ReplayHarness.create_for_mode.__func__

    def spy(cls, *args, **kwargs):
        seen.append(kwargs.get("seed"))
        return original(cls, *args, **kwargs)

    monkeypatch.setattr(ReplayHarness, "create_for_mode", classmethod(spy))
    summary = _multi(gt, tmp_path / "seeded.json", seed_base=100)
    assert seen == [100, 101, 102]
    assert summary["settings"]["seed_base"] == 100

    seen.clear()
    _multi(gt, tmp_path / "fixed.json")
    assert seen == [42, 42, 42]


def test_resume_refuses_a_different_seed_base(tmp_path, gt, monkeypatch):
    out = tmp_path / "ablation_x.json"
    _crash_on_call(monkeypatch, crash_at=2)
    with pytest.raises(KeyboardInterrupt):
        _multi(gt, out, seed_base=100)
    monkeypatch.undo()
    with pytest.raises(RuntimeError, match="seed_base"):
        _multi(gt, out, resume=True, seed_base=200)


def test_fallback_reason_is_taken_from_the_reasoning_prefix():
    from evaluation.replay_harness import _per_alert_decisions
    rows = _per_alert_decisions([
        {"alert_id": "X", "reasoning": "[LLM fallback: LLM returned no usable JSON verdict] heuristic text",
         "verdict_source": "heuristic_fallback"},
        {"alert_id": "Y", "reasoning": "model reasoning", "verdict_source": "llm"},
    ])
    assert rows[0]["fallback_reason"] == "LLM returned no usable JSON verdict"
    assert rows[1]["fallback_reason"] is None


def test_per_alert_records_keep_reasoning_evidence_and_trace():
    from evaluation.replay_harness import _per_alert_decisions
    trace = [{"step": 1, "tool": "get_parent_process", "args": {}, "status": "ok", "result_count": 1}]
    row = _per_alert_decisions([{
        "alert_id": "X", "actual": "Close", "reasoning": "source is allowlisted", "risk_factors": ["r1"],
        "evidence_extracted": ["Authorized-scanner check: ... All conditions met: no."],
        "investigation_trace": trace, "verdict_source": "llm",
    }])[0]
    assert row["reasoning"] == "source is allowlisted" and row["risk_factors"] == ["r1"]
    assert row["evidence_extracted"] == ["Authorized-scanner check: ... All conditions met: no."]
    assert row["investigation_trace"] == trace
