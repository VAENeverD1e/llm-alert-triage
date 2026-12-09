# Lab Notes — Operational Lessons

Practical lessons from running the collection lab (FLARE-VM victim, ELK + Fleet server). Newest first.

## 2026-12-09 — T1053.005 r07 run

### `labrun.ps1` on the VM was an old copy without `-Split`

* **Symptom:** the copy of `labrun.ps1` on the FLARE-VM did not have the `-Split` parameter that the repository version (`scripts/labrun/labrun.ps1`) has.
* **Fix:** copy the script from the repository to the VM, dot-source it again, then take a **new snapshot**.

### Fleet check-in failed with a TCP timeout after `elastic-agent` on elk-siem restarted

* **Symptom:** the agent on the victim could not check in with Fleet: TCP timeout to `192.168.75.11:8220`. It started after `elastic-agent` on elk-siem restarted (08:14:45Z). Afterwards ping, port 8220 and port 9200 on 192.168.75.11 were all reachable from the victim.
* **Cause:** not established.
* **Fix:** TODO — to be filled in by the lab operator: how the check-in was finally fixed.

### "Không đọc được commit atomics" warning

* **Symptom:** `labrun.ps1` prints the warning "Không đọc được commit atomics" (cannot read the atomics commit).
* **Cause:** the atomics were installed from a zip archive, not a git clone, so the commit cannot be read.
* **Effect:** `atomics_version` uses the fallback hash instead of a commit id.

## 2026-12-04 — T1053.005 pilot

### Fleet agent rejected after an ELK snapshot restore

* **Symptom:** after restoring the ELK VM to an older snapshot, the Elastic Agent on the victim reports `401 ... unable to find apikey`. `elastic-agent status` still shows *Healthy*, but Fleet no longer lists the agent and Discover receives no new events.
* **Cause:** the agent's API key was created after the snapshot, so it no longer exists in Elasticsearch.
* **Fix:** re-enroll with a fresh enrollment token: `elastic-agent enroll --force --url=<fleet_url> --enrollment-token=<token>`.
* **Prevention:** `labrun.ps1` checks the agent before every run and refuses to start when the status is not healthy or the agent log shows a recent 401.

### Snapshot order

1. Take the FLARE-VM snapshot only **after** the agent is Healthy **and** its events are visible in Discover.
2. Take the ELK snapshot right after that.
3. Do not restore ELK while a collection campaign is running.

### Before reverting the victim VM

Wait until the run's events are visible in Discover before running cleanup and reverting the snapshot: reverting early can drop events the agent has not shipped yet.

### Export runs on the host

`scripts/export_alerts.py` runs on the host machine from the repo root, not on the ELK VM. `ELASTIC_URL` in the host's `.env` must be the NAT address (`https://192.168.31.130:9200`).

### Version skew (watch)

The agent on the VM is 8.19.14, newer than Fleet/Kibana 8.19.13. No problems seen so far; recorded so it can be ruled out if ingestion breaks.
