"""
List the exported holdout alert files with the fields needed to check them by hand.

    python scripts/check_holdout_files.py

Prints one line per file in data/*_scenarios/ whose name has _HA_ or _HB_:
file, event time, source -> destination:port, rule_id (first 8), rule created_at,
workflow status, and the process command line (T1053.005).
Then flags: two files of one run with the same port / command line (duplicate),
rule_id or created_at different from the expected rule, status not 'open'.
"""
import glob
import json
import os
import re
from collections import defaultdict

EXPECTED = {  # technique -> (rule_id prefix, created_at prefix)  (ADR-010, ADR-012)
    "T1046": ("e8aefbbb", "2026-12-03T13:19:47"),
    "T1053.005": ("b45f0907", "2026-12-04T08:34:15.436"),
}


def get(src, dotted):
    """Value of a field stored flat ('a.b.c') or nested ({'a': {'b': ...}})."""
    if dotted in src:
        return src[dotted]
    parts = dotted.split(".")
    for i in range(len(parts) - 1, 0, -1):   # mixed: 'kibana.alert' flat + nested rest, etc.
        head = ".".join(parts[:i])
        if head in src and isinstance(src[head], dict):
            v = get(src[head], ".".join(parts[i:]))
            if v is not None:
                return v
    cur = src
    for p in parts:
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur


def first(v):
    return v[0] if isinstance(v, list) and v else v


def main():
    files = sorted(f for f in glob.glob("data/*_scenarios/*.json") if re.search(r"_H[AB]_", os.path.basename(f)))
    if not files:
        print("No holdout files found (run from the repo root).")
        return
    rows, by_run, problems = [], defaultdict(list), []
    for f in files:
        name = os.path.basename(f)
        m = re.match(r"(attack|benign)_(T[\d.]+)_(H[AB]_[A-Z]\d+b?)_", name)
        tech, run = (m.group(2), m.group(3)) if m else ("?", name)
        with open(f, encoding="utf-8") as fh:
            src = json.load(fh).get("_source", {})
        r = dict(
            file=name, tech=tech, run=run,
            time=str(first(get(src, "kibana.alert.original_time")) or "")[:19],
            src_ip=first(get(src, "source.ip")) or "",
            dst=f"{first(get(src, 'destination.ip')) or ''}:{first(get(src, 'destination.port')) or ''}",
            rule_id=str(first(get(src, "kibana.alert.rule.rule_id")) or ""),
            created=str(first(get(src, "kibana.alert.rule.created_at")) or ""),
            status=first(get(src, "kibana.alert.workflow_status")) or "",
            cmd=first(get(src, "process.command_line")) or "",
        )
        rows.append(r)
        by_run[(tech, run)].append(r)
        exp = EXPECTED.get(tech)
        if exp and not r["rule_id"].startswith(exp[0]):
            problems.append(f"{name}: rule_id {r['rule_id']} (expected {exp[0]}...)")
        if exp and not r["created"].startswith(exp[1]):
            problems.append(f"{name}: rule created_at {r['created']} (expected {exp[1]})")
        if r["status"] != "open":
            problems.append(f"{name}: workflow_status '{r['status']}'")

    for r in rows:
        line = f"{r['file']:<60} {r['time']}  {r['src_ip']:>15} -> {r['dst']:<21} rule={r['rule_id'][:8]} created={r['created'][:19]}"
        if r["cmd"]:
            line += f"\n{'':<62}cmd: {r['cmd']}"
        print(line)

    print()
    for (tech, run), rs in sorted(by_run.items()):
        key = "dst" if tech == "T1046" else "cmd"
        seen = defaultdict(list)
        for r in rs:
            seen[r[key]].append(r["file"])
        for k, fs in seen.items():
            if len(fs) > 1:
                problems.append(f"{run}: {len(fs)} files with the same {'port' if key == 'dst' else 'command line'} "
                                f"({k}) -> keep one, no ground-truth row for: {', '.join(fs[1:])}")
    print("\n".join(problems) if problems else "No problems found.")
    print(f"\n{len(rows)} file(s) checked.")


if __name__ == "__main__":
    main()