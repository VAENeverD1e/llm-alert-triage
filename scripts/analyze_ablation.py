"""Derive the evaluation-chapter numbers from stored ablation result files.

Usage:
    python scripts/analyze_ablation.py evaluation/results/rerun_2026-12b [more_dirs...]

Reads <dir>/ablation/ablation_<config>.json. Per-run counts, strict metrics and
the exact McNemar test against B0 (escalate every alert) need only the stored
metrics, so they also work for older files; the per-alert sections need the
`decisions` records written since ADR-015, and the error section needs the
reasoning and evidence kept since ADR-018.
"""

import json
import sys
from collections import Counter
from math import comb
from pathlib import Path

CONFIG_ORDER = ["heuristic_baseline", "rule_baseline_b2", "llm_zero_shot", "llm_enrich_only", "llm_rag_only",
                "full_pipeline_no_rule", "full_pipeline", "full_pipeline_agentic_no_rule",
                "full_pipeline_agentic"]
SHORT = {"Escalate": "E", "Close": "C", "Unknown": "U"}


def class_sizes(run: dict) -> tuple:
    """(attacks, benign) of a run: counted from the per-alert records, else
    from the confusion counts when no alert is Unknown, else half and half
    (older files from the balanced benchmark)."""
    m, ds = run["metrics"], run.get("decisions") or []
    if ds:
        c = Counter(d["scenario_type"] for d in ds)
        return c["attack"], c["benign"]
    if not m.get("unknown_count"):
        return m["tp"] + m["fn"], m["fp"] + m["tn"]
    return m["total"] // 2, m["total"] - m["total"] // 2


def mcnemar_vs_escalate_all(metrics: dict, n_attack: int) -> tuple:
    """(b, c, p): b = benign correctly closed, c = attacks not escalated.

    These are the only pairs on which a configuration and B0 differ in
    correctness. An Unknown counts as incorrect for either class (strict).
    """
    b, c = metrics["tn"], n_attack - metrics["tp"]
    n = b + c
    if n == 0:
        return b, c, 1.0
    p = 2 * sum(comb(n, k) for k in range(min(b, c) + 1)) / 2**n
    return b, c, min(1.0, p)


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> tuple:
    """Exact binomial confidence interval, found by bisection."""
    def tail_ge(p):
        return sum(comb(n, i) * p**i * (1 - p) ** (n - i) for i in range(k, n + 1))

    def tail_le(p):
        return sum(comb(n, i) * p**i * (1 - p) ** (n - i) for i in range(0, k + 1))

    def solve(f, increasing):
        lo, hi = 0.0, 1.0
        for _ in range(60):
            mid = (lo + hi) / 2
            if (f(mid) < alpha / 2) == increasing:
                lo = mid
            else:
                hi = mid
        return (lo + hi) / 2

    low = 0.0 if k == 0 else solve(tail_ge, True)
    high = 1.0 if k == n else solve(tail_le, False)
    return low, high


def class_counts(decisions: list, scenario: str) -> str:
    c = Counter(d["actual"] for d in decisions if d["scenario_type"] == scenario)
    return f"E{c['Escalate']} C{c['Close']} U{c['Unknown']}"


def llm_decided_only(decisions: list) -> dict:
    """Confusion counts over verdicts the model itself decided."""
    kept = [d for d in decisions if d["verdict_source"] == "llm" and d["actual"] != "Unknown"]
    c = Counter((d["expected"], d["actual"]) for d in kept)
    return {
        "n": len(kept),
        "tp": c[("Escalate", "Escalate")], "fn": c[("Escalate", "Close")],
        "fp": c[("Close", "Escalate")], "tn": c[("Close", "Close")],
    }


def load(results_dir: Path) -> dict:
    out = {}
    for cid in CONFIG_ORDER:
        path = results_dir / "ablation" / f"ablation_{cid}.json"
        if path.exists():
            out[cid] = json.loads(path.read_text(encoding="utf-8"))
    return out


def report(results_dir: Path) -> None:
    configs = load(results_dir)
    print(f"\n# {results_dir.as_posix()}")
    if not configs:
        print("no result files")
        return

    for cid, data in configs.items():
        prov = data.get("provenance") or {}
        print(f"\n## {cid} [{data.get('status')}, {data.get('runs_completed')}/{data.get('runs_requested')} runs]")
        print(f"commit={prov.get('git_commit')} dirty={prov.get('git_dirty')} ollama={prov.get('ollama_version')} "
              f"digest={str(prov.get('model_digest'))[:12]} started={data.get('started_at')}")
        print("run seed | TP FP TN FN U | prec rec F1 kappa cov | rec_s spec_s acc_s | b c p | fb err | latency_s")
        for run in data["individual_runs"]:
            m = run["metrics"]
            n_attack, _ = class_sizes(run)
            b, c, p = mcnemar_vs_escalate_all(m, n_attack)
            print(f"{run['iteration']} {run.get('seed')} | {m['tp']} {m['fp']} {m['tn']} {m['fn']} {m['unknown_count']} | "
                  f"{m['precision']:.3f} {m['recall']:.3f} {m['f1_score']:.3f} {m['cohens_kappa']:.3f} {m['coverage']:.3f} | "
                  f"{m['recall_strict']:.3f} {m['specificity_strict']:.3f} {m['accuracy_strict']:.3f} | "
                  f"{b} {c} {p:.3f} | {m['heuristic_fallback_count']} {m['error_fallback_count']} | "
                  f"{m['mean_latency_ms'] / 1000:.1f}")
        print("realistic subset: run | TP FP TN FN U | prec rec F1 kappa")
        for run in data["individual_runs"]:
            m = run.get("metrics_realistic_only")
            if m:
                print(f"{run['iteration']} | {m['tp']} {m['fp']} {m['tn']} {m['fn']} {m['unknown_count']} | "
                      f"{m['precision']:.3f} {m['recall']:.3f} {m['f1_score']:.3f} {m['cohens_kappa']:.3f}")

        first = data["individual_runs"][0]["metrics"]
        n_attack, n_benign = class_sizes(data["individual_runs"][0])
        rec_lo, rec_hi = clopper_pearson(first["tp"], n_attack)
        fpr_lo, fpr_hi = clopper_pearson(first["fp"], n_benign)
        print(f"run 1 exact 95% CI: recall {rec_lo:.2f}-{rec_hi:.2f}, FPR {fpr_lo:.2f}-{fpr_hi:.2f}")

        runs = [r for r in data["individual_runs"] if r.get("decisions")]
        if not runs:
            print("no per-alert records")
            continue
        for run in runs:
            d = run["decisions"]
            line = f"run {run['iteration']}: attacks {class_counts(d, 'attack')}; benign {class_counts(d, 'benign')}"
            decided = llm_decided_only(d)
            if decided["n"]:
                line += (f"; llm-decided n={decided['n']} tp={decided['tp']} fn={decided['fn']} "
                         f"fp={decided['fp']} tn={decided['tn']}")
            print(line)
        vectors = {tuple(d["actual"] for d in r["decisions"]) for r in runs}
        print(f"distinct decision vectors over {len(runs)} runs: {len(vectors)}")
        fallbacks = Counter(
            (d["alert_id"], d["scenario_type"], d["actual"], d["verdict_source"], d["fallback_reason"])
            for r in runs for d in r["decisions"] if d["verdict_source"] in ("heuristic_fallback", "error_fallback")
        )
        for key, count in sorted(fallbacks.items(), key=str):
            print(f"  fallback x{count}: {key}")

    ids = []
    for data in configs.values():
        for run in data["individual_runs"]:
            ids = ids or [d["alert_id"] for d in run.get("decisions") or []]
    if not ids:
        return
    print("\n## Per alert: decisions over runs (confidence range)")
    print("alert | " + " | ".join(configs))
    for aid in ids:
        cells = []
        for data in configs.values():
            ds = [d for r in data["individual_runs"] for d in r.get("decisions") or [] if d["alert_id"] == aid]
            if not ds:
                cells.append("-")
                continue
            counts = Counter(SHORT.get(d["actual"], d["actual"]) for d in ds)
            confs = [d["confidence"] for d in ds if d["confidence"] is not None]
            span = f" ({min(confs):.2f}-{max(confs):.2f})" if confs else ""
            cells.append("".join(f"{k}{v}" for k, v in sorted(counts.items())) + span)
        print(f"{aid} | " + " | ".join(cells))

    explain_errors(configs)


def _clip(text, n=600):
    text = " ".join(str(text or "").split())
    return text if len(text) <= n else text[: n - 3] + "..."


def explain_errors(configs: dict) -> None:
    """For every wrong decision, the first run's reasoning, the evidence it was given and the trace."""
    rows = []
    for cid, data in configs.items():
        seen = set()
        for run in data["individual_runs"]:
            for d in run.get("decisions") or []:
                if d["actual"] == d["expected"] or d["alert_id"] in seen or "reasoning" not in d:
                    continue
                seen.add(d["alert_id"])
                rows.append((cid, run["iteration"], d))
    if not rows:
        return
    print("\n## Wrong decisions: reasoning, evidence and trace (first wrong run per alert)")
    for cid, it, d in rows:
        print(f"\n### {cid} | {d['alert_id']} | expected {d['expected']}, got {d['actual']} "
              f"({d['confidence']}) in run {it}")
        print(f"reasoning: {_clip(d.get('reasoning'))}")
        if d.get("risk_factors"):
            print(f"risk factors: {_clip('; '.join(d['risk_factors']), 300)}")
        for line in d.get("evidence_extracted") or []:
            print(f"  evidence: {_clip(line, 450)}")
        for t in d.get("investigation_trace") or []:
            print(f"  trace: step {t.get('step')} {t.get('tool')} {t.get('args')} -> {t.get('status')}"
                  f"{' (' + str(t.get('result_count')) + ')' if t.get('result_count') is not None else ''}")


if __name__ == "__main__":
    for arg in sys.argv[1:] or ["evaluation/results/rerun_2026-12b"]:
        report(Path(arg))
