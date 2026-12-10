# Playbook criteria: what this lab can verify

Status of every TP/FP criterion in `playbooks/` against the data this lab
actually has (thesis review R12, 2026-12-10). Only PB-T1003.001 carries the
tags inside its prompt-visible criteria; for the other playbooks this file is
the record, so that, among the playbook criteria shown to the model, only the
LSASS ones differ between the d41a5a8 run and the December diagnostic run.

Tags:

| Tag | Meaning |
|-----|---------|
| `alert` | In the alert document itself (the rule's Sysmon or Suricata event) |
| `enrich` | Fetched by deterministic Stage 1: parent process (Sysmon 1), host from IP, T1046 scanner allowlist. Only when the host's telemetry is in the cluster, which is not the case for the 16-alert benchmark |
| `agentic` | Only the agentic Stage 1 tools could fetch it (child processes, Sysmon 3 connections, host timeline). The agentic mode was not evaluated |
| `doc` | A site fact recorded in the playbook itself (allowlist rows, windows, scope) |
| `not queried` | The lab collects it but deterministic Stage 1 does not fetch it: file creation (Sysmon 11) and Windows Security logons (4624/4625/4648, dataset `system.security`; only the agentic logon tool queries them) |
| `no data` | Needs data the lab does not collect: image loads and signatures (Sysmon 7), installation records, user roles, threat intel, flow history, other hosts |

Checked against the cluster on 2026-12-10: Sysmon Event IDs 1, 3, 11, 13 and
22, Windows Security logon events and Suricata events are present; there are
no Sysmon Event 7 documents. There are currently no Sysmon Event 10 documents
either, so the LSASS rule has nothing to match in the present cluster (the
benchmark's LSASS attack alert was exported earlier).

A criterion tagged `no data` or `not queried` is never confirmed absent in the
deterministic pipeline, so it must not be a precondition for closing. Where a playbook's FP list contains one, the
playbook cannot reach Close under its own "verify everything" rule; these
cases are marked **blocks Close**.

## PB-T1003.001 LSASS memory

Tags are in the playbook text. FP list: `alert`, `alert`, `enrich` (optional).
The earlier FP list required "no dump file" and "no follow-on authentication
anomalies" (`not queried`, **blocked Close**); removed 2026-12-10.

## PB-T1046 Network scan (Suricata)

| Criterion | Tag |
|-----------|-----|
| TP: source IP is not an authorized scanner | `enrich` (allowlist) + `doc` |
| TP: outside business hours / maintenance window, or during an incident | `alert` (time) + `doc` (windows); incident status `no data` |
| TP: sensitive ports (445, 3389, 22, 5985/5986) | `alert` |
| TP: targets the Domain Controller | `alert` + `doc` (lab has no DC) |
| TP: exploitation follows in the same session | `no data` (only further Suricata alerts would show it) |
| TP: scanning process has a suspicious parent | `agentic` (Sysmon 1 on the scanning host, if it is a monitored Windows host) |
| FP: source IP is a documented scanner | `enrich` + `doc` |
| FP: within an authorized window | `alert` + `doc` |
| FP: targets match the scanner's scope | `alert` + `doc` |
| FP: no exploitation follows | `no data` — **blocks Close** |

## PB-T1053.005 Scheduled task (Sysmon 1, `schtasks.exe`)

| Criterion | Tag |
|-----------|-----|
| TP: action in a user-writable or temp path | `alert` (command line) |
| TP: encoded PowerShell or download cradle | `alert` |
| TP: random-looking or impersonating task name | `alert` |
| TP: creator is not a recognized installer | `alert` (parent in Event 1) |
| TP: created by a non-administrative account | `alert` (user); privilege level `no data` |
| TP: a Run key write or LSASS alert preceded it | `agentic` (timeline) |
| TP: allowlisted name with a different action or schedule | `alert` + `doc` |
| FP: matches an allowlist row on name, action and schedule | `alert` + `doc` |
| FP (alt.): action is a signed executable in Program Files | path `alert`; signature `no data` |
| FP (alt.): parent is an installer with a matching installation | parent `alert`; installation `no data` |
| FP (alt.): task name matches the installed product | `no data` |
| FP (alt.): task visible and expected in Task Scheduler | `no data` |

The allowlist route is fully verifiable; the alternative route is blocked by
`no data` criteria.

## PB-T1055.001 DLL injection via mavinject (Sysmon 1)

| Criterion | Tag |
|-----------|-----|
| TP: parent is powershell, cmd or any user process | `alert` |
| TP: DLL in a user-writable or temp path | `alert` (command line) |
| TP: DLL unsigned or unknown publisher | `no data` (Sysmon 7 not collected) |
| TP: target makes unusual outbound connections | `agentic` (Sysmon 3) |
| TP: environment does not use App-V | `doc` (the lab does not use App-V) |
| FP: environment documented as using App-V | `doc` — false in this lab, **blocks Close** |
| FP: parent is a signed App-V / Installer component | name `alert`; signature `no data` |
| FP: DLL signed by Microsoft in a protected path | path `alert`; signature `no data` — **blocks Close** |
| FP: no suspicious follow-on activity | `agentic` / `no data` — **blocks Close** |

Under its own criteria this playbook cannot close any alert in this lab,
because the lab does not use App-V; `BNG-T1055.001` is labelled Close.

## PB-T1059.001 Encoded PowerShell (Sysmon 1)

| Criterion | Tag |
|-----------|-----|
| TP: decoded payload contacts an external IP or downloads | `alert` (decoded command) for intent; the connection itself `agentic` |
| TP: parent is an Office application | `alert` |
| TP: user is not an administrator without a reason | user `alert`; privilege `no data` |
| TP: later Sysmon 3 to a non-standard port | `agentic` |
| TP: Run key write follows | `agentic` (timeline, Sysmon 13) |
| FP: parent is a known management tool | `alert` |
| FP: user is an administrator with a documented need | `no data` |
| FP: payload matches a known-good deployment script | `alert` + `doc` (no script inventory in the playbook) |
| FP: no suspicious follow-on activity | `agentic` / `no data` — **blocks Close** |

## PB-T1071.001 C2 beaconing (Suricata)

| Criterion | Tag |
|-----------|-----|
| TP: known malware user agent | `alert` |
| TP: external destination flagged in threat intel | IP `alert`; intel `no data` |
| TP: periodic traffic | `no data` (needs flow history; one alert per event) |
| TP: beaconing process spawned from a browser, mail or document app | `agentic` (Sysmon 3 + 1 on the source host) |
| TP: Suricata "A Network Trojan was detected" category | `alert` |
| FP: internal destination | `alert` |
| FP: source is a known red-team host | `alert` + `doc` (no list in the playbook) |
| FP: user agent matches an authorized automation tool | `alert` + `doc` (no inventory in the playbook) |
| FP: one-time burst, no recurrence | `no data` — **blocks Close** |

## PB-T1547.001 Run key persistence (Sysmon 13)

| Criterion | Tag |
|-----------|-----|
| TP: executable in a user-writable directory | `alert` (registry value data) |
| TP: executable unsigned or invalid signature | `no data` |
| TP: writer is powershell, cmd or reg without a prior installer | writer `alert`; prior installer `agentic` |
| TP: random-looking value name | `alert` |
| TP: download or dropper event preceded it | `agentic` |
| FP: executable under Program Files or ProgramData with a vendor signature | path `alert`; signature `no data` — **blocks Close** |
| FP: writer is an installer with a matching installation | writer `alert`; installation `no data` |
| FP: value name matches a known product | `alert` |

## Consequence for the evaluation

On the 16-alert benchmark no host has telemetry in the cluster, so every
`enrich` and `agentic` criterion is unavailable too. For five of the seven
playbooks, a model that applied the FP rules literally could not close the
benign alert. Closures that the model did make therefore did not follow the
playbook's own closure rule; this is one explanation of over-escalation and
of closures alike (thesis §6.6.2).
