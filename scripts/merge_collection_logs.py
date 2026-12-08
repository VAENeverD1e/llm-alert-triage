"""
Merge the per-VM collection logs written by scripts/labrun/labrun.ps1 into data/collection_log.csv.

    python scripts/merge_collection_logs.py "D:/lab-share/labruns/collection_log_*.csv" "elk_logs/collection_log_*.csv"
    python scripts/merge_collection_logs.py <glob> [<glob> ...] [--out data/collection_log.csv]

- One row per run_id. If a run appears in several logs, the fields are combined: a non-empty value wins over an
  empty one; when two logs disagree on a non-empty value the run is reported and the first file's value is kept.
- Values already filled in the existing output file (alert_fired, alert_count, exported_files, reviewer, notes)
  are preserved, so the merge can be re-run after new logs arrive.
- Columns follow $LabColumns in labrun.ps1; unknown columns are reported and dropped.
- Rows are sorted by started_utc.
"""
import argparse
import csv
import glob
import os
import sys

COLUMNS = [
    "run_id", "technique_id", "scenario_type", "split", "source", "atomic_test", "atomics_version",
    "tool_cmd", "src_host", "src_ip", "dst_host", "dst_ip", "ports", "started_utc", "ended_utc",
    "alert_fired", "alert_count", "exported_files", "reviewer", "notes",
]


def read_rows(path):
    with open(path, encoding="utf-8-sig", newline="") as f:   # labrun.ps1 writes UTF-8 with BOM
        reader = csv.DictReader(f)
        unknown = [c for c in (reader.fieldnames or []) if c not in COLUMNS]
        if unknown:
            print(f"warning: {path}: dropping unknown column(s) {', '.join(unknown)}", file=sys.stderr)
        if "run_id" not in (reader.fieldnames or []):
            sys.exit(f"{path}: no run_id column - not a collection log")
        return [{c: (row.get(c) or "").strip() for c in COLUMNS} for row in reader if (row.get("run_id") or "").strip()]


def merge(paths, existing=None):
    merged, conflicts = {}, []
    sources = ([("existing output", existing)] if existing else []) + [(p, read_rows(p)) for p in paths]
    for name, rows in sources:
        for row in rows:
            cur = merged.setdefault(row["run_id"], dict(row))
            for c in COLUMNS:
                if not row[c] or cur[c] == row[c]:
                    continue
                if not cur[c]:
                    cur[c] = row[c]
                else:
                    conflicts.append((row["run_id"], c, cur[c], row[c], name))
    return merged, conflicts


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("patterns", nargs="+", help="glob patterns of collection_log_*.csv files")
    ap.add_argument("--out", default="data/collection_log.csv")
    args = ap.parse_args()

    paths = sorted({p for pat in args.patterns for p in glob.glob(pat)})
    if not paths:
        sys.exit("no input file matches: " + " ".join(args.patterns))
    existing = read_rows(args.out) if os.path.exists(args.out) else None

    merged, conflicts = merge(paths, existing)
    rows = sorted(merged.values(), key=lambda r: (r["started_utc"], r["run_id"]))

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)

    print(f"{len(paths)} log file(s) -> {len(rows)} run(s) written to {args.out}")
    for run, col, kept, other, name in conflicts:
        print(f"conflict: {run}.{col}: kept {kept!r}, ignored {other!r} from {name}", file=sys.stderr)
    empty = [r["run_id"] for r in rows if not r["alert_fired"]]
    if empty:
        print("alert_fired still empty for:", ", ".join(empty))


if __name__ == "__main__":
    main()
