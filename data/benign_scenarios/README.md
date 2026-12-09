# Benign Scenarios Noise Generators

This directory contains scripted benign telemetry noise mimicking everyday enterprise activity (admin maintenance, SCCM deployment, background telemetry, patch management) to evaluate false positive reduction across 7 MITRE ATT&CK techniques:

| File | Technique ID | Technique Name | Telemetry / Benign Context | Expected Verdict |
|---|---|---|---|---|
| `benign_T1003.001_lsass_wmi.json` | T1003.001 | OS Credential Dumping: LSASS Memory | Sysmon Event 10: `svchost.exe` WMI handle query, mask `0x1410`, CallTrace `cimwin32.dll` | **Close** |
| `benign_T1046_nessus_scan.json` | T1046 | Network Service Discovery | Suricata IDS: Authorized Nessus scanner from corporate security subnet (`10.0.0.50`) | **Close** |
| `benign_T1053.005_updater_task.json` | T1053.005 | Scheduled Task/Job: Scheduled Task | Sysmon Event 1: `schtasks.exe` registering Google Chrome / Defender daily updater task | **Close** |
| `benign_T1055.001_appv_virtualization.json` | T1055.001 | Process Injection: DLL Injection | Sysmon Event 1: `AppVClient.exe` injecting Office App-V virtualization subsystem DLL | **Close** |
| `benign_T1059.001_sccm_inventory.json` | T1059.001 | Command and Scripting Interpreter: PowerShell | Sysmon Event 1: SCCM (`CcmExec.exe`) running standard hardware inventory script | **Close** |
| `benign_T1071.001_1_onedrive_sync.json` | T1071.001 | Application Layer Protocol: Web Protocols (C2) | Suricata IDS: Legitimate Microsoft OneDrive cloud storage HTTPS heartbeat sync | **Close** |
| `benign_T1071.001_2_update_connection.json` | T1071.001 | Suspicious Script Outbound Network Connection | Sysmon Event 3: Windows Update service (`wuauserv`) outbound check to Microsoft CDN | **Close** |
| `benign_T1547.001_teams_run_key.json` | T1547.001 | Registry Run Keys / Startup Folder | Sysmon Event 13: Microsoft Teams registering auto-start under user HKCU Run key | **Close** |

## Known limitations

- These files are hand-written, pre-normalized JSON (no Kibana `_source`), whereas the attack files are raw
  Kibana alerts. The two classes therefore take different parsing paths. New benign samples should be exported
  from Kibana in the same raw format (see `DATA_COLLECTION_PLAN.md`).
- Three samples match an exclusion of the corresponding real Kibana rule and could never be raised as alerts.
  They are kept for comparability but flagged in `data/ground_truth.jsonl` with `"rule_would_fire": false`
  and excluded from `metrics_realistic_only`:
  - `benign_T1003.001_lsass_wmi.json` (rule excludes `svchost.exe` + `0x1410` and `wmiprvse` + `cimwin32`)
  - `benign_T1055.001_appv_virtualization.json` (rule excludes parent `AppVClient.exe`)
  - `benign_T1071.001_2_update_connection.json` (rule only matches destination ports 8080/4444/8888/1337)


## Lab-collected T1046 (dev split, 2026-12-08)

Raw Kibana alerts exported from the lab (`scripts/export_alerts.py`). Ground truth: `data/ground_truth_dev.jsonl`
(`label_confidence = medium`: the PB-T1046 allowlist was amended after the runs, see `docs/decisions.md` ADR-011).

| File | Run | Activity | Expected Verdict |
|---|---|---|---|
| `benign_T1046_b01_nmap_inventory_scan.json`, `..._2.json` | b01 | Inventory `nmap -sS` top-1000 from the allowlisted scanner 192.168.75.11 | **Close** |
| `benign_T1046_b03_nmap_db_audit.json`, `..._2.json` | b03 | DB audit `nmap -sT` from 192.168.75.12 under CR-2026-1208 | **Close** |

## Lab-collected T1053.005 (dev split, 2026-12-04 / 2026-12-09)

Raw Kibana alerts exported from the lab (`scripts/export_alerts.py`). Ground truth: `data/ground_truth_dev.jsonl`
(`label_confidence = high`: each task matches one row of the PB-T1053.005 allowlist; the four original rows were committed in `a20666e` before the first benign run, and the `InventoryAgent` row in `d9f3b4c` before b02).
Two detection rules were used (KQL, then EQL after 2026-12-04T08:34:15Z); each ground-truth row records which one in `detection_rule`.
Details: `docs/decisions.md` ADR-012 and ADR-014 (b02).

| File | Run | Activity | Rule | Expected Verdict |
|---|---|---|---|---|
| `benign_T1053.005_b01_schtasks_daily_backup.json` | b01 | `NightlyBackup`, `DAILY`, `powershell.exe -File C:\Scripts\backup.ps1` | KQL `ecc7ff67` | **Close** |
| `benign_T1053.005_b03r2_schtasks_logon_cleanup.json` | b03_r2 | `IT-LogonCleanup`, `ONLOGON` | EQL `b45f0907` | **Close** |
| `benign_T1053.005_b04_schtasks_logrotate.json` | b04 | `LogRotate`, `DAILY`, script under `Program Files` | EQL `b45f0907` | **Close** |
| `benign_T1053.005_b05_schtasks_patchreboot.json` | b05 | `PatchReboot`, `ONCE` | EQL `b45f0907` | **Close** |
| `benign_T1053.005_b02_schtasks_onstart_inventory_agent.json` | b02 | `InventoryAgent`, `ONSTART`, `/ru SYSTEM`, binary under `Program Files`; near-miss (the playbook rates `/sc onstart` High). Covers the allowlist branch only, not the installer branch (ADR-014) | EQL `b45f0907` | **Close** |

The first b03 run produced no alert under the KQL rule (case-sensitive wildcard) and has no file here; see ADR-012.
`benign_T1053.005_updater_task.json` (top table) is the older hand-written sample and is not part of the dev split.
