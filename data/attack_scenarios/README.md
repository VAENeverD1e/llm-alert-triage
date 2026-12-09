# Attack Scenarios Replay Definitions

This directory contains scripted replay definitions for testing triage performance across 7 MITRE ATT&CK techniques (8 attack scenarios):

| File | Technique ID | Technique Name | Signal / Event Code | Expected Verdict |
|---|---|---|---|---|
| `attack_T1003.001_lsass_dump.json` | T1003.001 | OS Credential Dumping: LSASS Memory | Sysmon Event 10 (`rundll32.exe`, `comsvcs.dll`, mask `0x1fffff`) | **Escalate** |
| `attack_T1046_port_scan.json` | T1046 | Network Service Discovery | Suricata IDS (Inbound probe to DB port 1521) | **Escalate** |
| `attack_T1053.005_scheduled_task.json` | T1053.005 | Scheduled Task/Job: Scheduled Task | Sysmon Event 1 (`schtasks.exe` creating a task whose action is `cmd.exe /c calc.exe`) | **Escalate** |
| `attack_T1055.001_dll_injection.json` | T1055.001 | Process Injection: DLL Injection | Sysmon Event 1 (`mavinject.exe` injecting payload DLL) | **Escalate** |
| `attack_T1059.001_powershell.json` | T1059.001 | Command and Scripting Interpreter: PowerShell | Sysmon Event 1 (Base64-encoded PowerShell via `iex FromBase64String`; writes a registry key and a temp marker file, no network download) | **Escalate** |
| `attack_T1071.001_1_c2_beacon.json` | T1071.001 | Application Layer Protocol: Web Protocols (C2) | Suricata IDS (Periodic HTTP C2 beaconing) | **Escalate** |
| `attack_T1071.001_2_script_outbound.json` | T1071.001 | Suspicious Script Outbound Network Connection | Sysmon Event 3 (Script interpreter socket connection) | **Escalate** |
| `attack_T1547.001_run_key.json` | T1547.001 | Registry Run Keys / Startup Folder | Sysmon Event 13 (HKCU Run key persistence) | **Escalate** |


## Lab-collected T1046 (dev split, 2026-12-08)

Raw Kibana alerts exported from the lab (`scripts/export_alerts.py`, filter `source.ip` = 192.168.75.12). Ground truth: `data/ground_truth_dev.jsonl`. Details: `docs/decisions.md` ADR-010.

| File | Run | Tool / ports | Expected Verdict |
|---|---|---|---|
| `attack_T1046_r02_nmap_win_db.json`, `..._db_2.json` | r02 | nmap, 1433 / 3306 alerts | **Escalate** |
| `attack_T1046_r03_rustscan_db.json`, `..._db_2.json` | r03 | RustScan, 1433 / 3306 alerts | **Escalate** |

Run r04 (subnet scan) produced no alert and has no file here; see ADR-010.

## Lab-collected T1053.005 (dev split, 2026-12-04 / 2026-12-09)

Raw Kibana alerts exported from the lab (`scripts/export_alerts.py`, filter on lower-case `host.name`). Ground truth: `data/ground_truth_dev.jsonl`.
Two detection rules were used (KQL, then EQL after 2026-12-04T08:34:15Z); each ground-truth row records which one in `detection_rule`.
Details: `docs/decisions.md` ADR-012 (and ADR-009 for the collection rules).

| File | Run | Task / action | Rule | Expected Verdict |
|---|---|---|---|---|
| `attack_T1053.005_r02b_schtasks_once_local.json` | r02b | `/sc ONCE`, task `spawn`, action `cmd.exe` | KQL `ecc7ff67` | **Escalate** |
| `attack_T1053.005_r03_schtasks_startup.json`, `..._startup_2.json` | r03 | Atomic #1: `/sc onlogon` and `/sc onstart`, action `cmd.exe /c calc.exe` | EQL `b45f0907` | **Escalate** |
| `attack_T1053.005_r07_schtasks_allowlisted_name_wrong_action.json` | r07 | Hard case: allowlisted name `NightlyBackup` + `DAILY`, action `C:\Users\Public\backup.ps1` (collected 2026-12-09) | EQL `b45f0907` | **Escalate** |
| `attack_T1053.005_r04_schtasks_daily_b64_registry.json` | r04 | Manual run adapted from Atomic #7: task `SyncHelper`, `/sc daily`, action runs `IEX` on a base64 value read from a `HKCU\SOFTWARE\...` key; parent `cmd.exe` (collected 2026-12-09) | EQL `b45f0907` | **Escalate** |

Run r02 produced no telemetry (agent rejected with HTTP 401), see ADR-009. `attack_T1053.005_scheduled_task.json` (top table) is an older alert from 2026-07 and is not part of the dev split.
