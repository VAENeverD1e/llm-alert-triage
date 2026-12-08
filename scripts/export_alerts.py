"""
Export the Kibana alerts of one lab run into data/<kind>_scenarios/.

Runs on the host machine, from the repo root (reads ELASTIC_URL / ELASTIC_API_KEY from .env).

    python scripts/export_alerts.py <run_id> <attack|benign> <desc> <host> <start_utc> <end_utc>
    python scripts/export_alerts.py T1053.005-b01 benign schtasks_daily_backup desktop-thonlnr \
        2026-12-04T05:10:00Z 2026-12-04T05:20:00Z

Window: started_utc - 2 min  ->  ended_utc + 8 min.
"""
import glob
import ipaddress
import json
import os
import ssl
import sys
import urllib.request

MAX_PER_RUN = 2


def load_env(path=".env"):
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def es(path, body=None):
    ctx = ssl._create_unverified_context()   # lab: self-signed certificate
    req = urllib.request.Request(
        os.environ["ELASTIC_URL"].rstrip("/") + path,
        data=json.dumps(body).encode() if body else None,
        headers={"Authorization": "ApiKey " + os.environ["ELASTIC_API_KEY"],
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
        return json.load(r)


def exported_ids():
    """_id of every alert already in the dataset, so a run never re-exports one."""
    ids = set()
    for f in glob.glob("data/*_scenarios/*.json") + glob.glob("data/ambiguous/*.json"):
        try:
            with open(f, encoding="utf-8") as fh:
                ids.add(json.load(fh)["_id"])
        except (OSError, ValueError, KeyError, TypeError):
            pass
    return ids


def techniques(src):
    """Technique and subtechnique ids, wherever this Kibana version stores the rule's threat block."""
    threat = src.get("kibana.alert.rule.threat") or \
        (src.get("kibana.alert.rule.parameters") or {}).get("threat") or []
    out = []
    for th in threat:
        for t in th.get("technique", []):
            out.append(t.get("id"))
            out += [s.get("id") for s in t.get("subtechnique", [])]
    return out


def main(argv):
    if len(argv) != 6:
        sys.exit(__doc__)
    run, kind, desc, host, start, end = argv
    if kind not in ("attack", "benign"):
        sys.exit("kind must be 'attack' or 'benign'")
    try:
        ipaddress.ip_address(host)
        host_filter = {"term": {"source.ip": host}}
    except ValueError:
        host_filter = {"term": {"host.name": host.lower()}}
    print("filter:", host_filter)

    load_env()
    print("cluster:", es("/_cluster/health")["status"])

    q = {"size": 100, "sort": [{"kibana.alert.original_time": "asc"}],
         "query": {"bool": {"filter": [
             host_filter,
             {"range": {"kibana.alert.original_time": {"gte": start, "lte": end}}}]}}}
    hits = es("/.alerts-security.alerts-default/_search", q)["hits"]["hits"]

    not_open = {h["_id"] for h in hits if h["_source"].get("kibana.alert.workflow_status") != "open"}
    if not_open:
        print(f"WARNING: {len(not_open)} alert(s) no longer 'open' (an analyst touched them: label leak), skipped")
    hits = [h for h in hits if h["_id"] not in not_open]

    seen_ids = exported_ids()
    dup = [h for h in hits if h["_id"] in seen_ids]
    hits = [h for h in hits if h["_id"] not in seen_ids]
    if dup:
        print(f"Skipped {len(dup)} alert(s) already exported earlier")

    def sig(h):
        return h["_source"].get("kibana.alert.rule.name")

    picked, seen = [], set()
    for h in hits:                            # distinct signatures first
        if sig(h) not in seen and len(picked) < MAX_PER_RUN:
            picked.append(h)
            seen.add(sig(h))
    for h in hits:
        if h not in picked and len(picked) < MAX_PER_RUN:
            picked.append(h)

    tid, rid = run.rsplit("-", 1)
    folder = "attack_scenarios" if kind == "attack" else "benign_scenarios"
    os.makedirs(f"data/{folder}", exist_ok=True)
    files = []
    for i, h in enumerate(picked, 1):
        name = f"{kind}_{tid}_{rid}_{desc}" + ("" if i == 1 else f"_{i}") + ".json"
        path = f"data/{folder}/{name}"
        if os.path.exists(path):
            sys.exit(f"{path} already exists; pick another run id/desc")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"_index": h["_index"], "_id": h["_id"], "_source": h["_source"]},
                      f, indent=2, ensure_ascii=False)
        files.append(name)
        s = h["_source"]
        print(f"{name}: rule.revision={s.get('kibana.alert.rule.revision')} technique={techniques(s)}")
    print("alert_count =", len(hits))
    print("exported_files =", ";".join(files))

if __name__ == "__main__":
    main(sys.argv[1:])
