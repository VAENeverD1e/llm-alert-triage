"""
Scan benchmark alerts for values that reveal the label (attack vs benign) or the lab identity.

By default each alert is scanned AFTER the harness sanitizer, i.e. exactly what the model sees.
--raw scans the files as stored, to compare.

    python scripts/check_leakage.py                          # every data/ground_truth*.jsonl
    python scripts/check_leakage.py data/ground_truth_dev.jsonl
    python scripts/check_leakage.py --raw

Exit code 1 when anything is found.
"""
import argparse
import glob
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

BAD = re.compile(
    r"atomic|AtomicRedTeam|\bART\b|benign|\btest\b|scanner|svc-security|victim|desktop-thonlnr|"
    r"192\.168\.31\.130|:5601|"
    # ATT&CK technique IDs (T1053, T1053.005, T1053_005_OnLogon); no trailing \b because a task
    # name such as T1053_005_OnLogon continues with "_". The rule's threat block is in ALLOW_PATHS.
    r"(?<![A-Za-z0-9])T1\d{3}(?:[._]\d{3})?",
    re.I,
)
BAD_KEYS = re.compile(r"workflow_|kibana\.alert\.reason|^reason$", re.I)
# The rule definition is identical for attack and benign alerts, so its text cannot leak the label.
ALLOW_PATHS = ("kibana.alert.rule", ".threat", "kibana.alert.original_event")


def scan(o, path=""):
    if isinstance(o, dict):
        for k, v in o.items():
            p = f"{path}.{k}"
            if BAD_KEYS.search(k) and not any(a in p for a in ALLOW_PATHS):
                yield p, "(key present)"
            yield from scan(v, p)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from scan(v, f"{path}[{i}]")
    elif isinstance(o, str):
        m = BAD.search(o)
        if m and not any(a in path for a in ALLOW_PATHS):
            start = max(0, m.start() - 30)
            yield path, o[start:m.end() + 30].replace("\n", " ")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("ground_truth", nargs="*", help="ground-truth .jsonl files (default: data/ground_truth*.jsonl)")
    ap.add_argument("--raw", action="store_true", help="scan the stored files, not the sanitized view")
    args = ap.parse_args()

    sanitize = None
    if not args.raw:
        import logging
        logging.disable(logging.INFO)
        from evaluation.replay_harness import ReplayHarness
        sanitize = ReplayHarness._sanitize_benchmark_alert

    files = args.ground_truth or sorted(glob.glob("data/ground_truth*.jsonl"))
    bad = checked = 0
    for gt in files:
        with open(gt, encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                row = json.loads(line)
                fp = row.get("file_path")
                if not fp or not os.path.exists(fp):
                    print(f"{gt}: {row.get('alert_id')}  missing file {fp}")
                    bad += 1
                    continue
                with open(fp, encoding="utf-8") as af:
                    alert = json.load(af)
                if sanitize:
                    alert = sanitize(alert)
                checked += 1
                for path, val in scan(alert):
                    print(f"{row.get('alert_id')}  {path}: {val}")
                    bad += 1

    view = "raw" if args.raw else "sanitized"
    print(f"{checked} alert(s) checked ({view}) in {len(files)} file(s): "
          + ("OK" if not bad else f"{bad} possible label leak(s)"))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
