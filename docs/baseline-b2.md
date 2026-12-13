# B2: rule-based triage baseline (specification)

Status: **accepted 2026-12-13** (decisions D1–D5 settled by the author;
D5 implemented by ADR-017). Implemented in `agent/verdict/rule_baseline.py`, tests in
`tests/test_rule_baseline_b2.py`. Binding from the commit that adds it.
Every later change needs its own ADR entry, and no change is allowed after
the holdout set has been scored.

## 1. Purpose

B2 is the "rule-based baseline" of the thesis title. It answers one
question: **given the same evidence, does the LLM verdict stage do better
than fixed rules written from the same playbooks?**

| Comparison | What differs | What it isolates |
|---|---|---|
| B2 vs C3 | Verdict: rules vs LLM | The value of the LLM reasoner |
| C3 vs C4 | Stage 1: deterministic vs agentic | The value of tool-calling investigation |
| B0, B1, H | — | Reference points (escalate all; stored severity; parent heuristic) |

B2 replaces nothing: B1 and H stay as reported.

## 2. Inputs and outputs

* **Inputs:** the sanitized `NormalizedAlert` and the **deterministic**
  Stage 1 output, exactly as C3 receives them: parent process (Sysmon 1),
  host from IP, T1046 scanner allowlist result.
* **Never used:** severity and risk score, the LLM, the agentic tools,
  the prompt-injection flag, and the alert's ground-truth file or `alert_id`.
* **Output:** `Escalate` or `Close`, never `Unknown`. B2 has no confidence:
  the field is set to 1.0 and is excluded from every threshold and
  calibration analysis. Each verdict records the IDs of the rules that
  decided it (section 5), so every B2 decision can be explained.

## 3. Decision procedure (all techniques)

For an alert of technique *T*:

1. If any **hard TP rule** of *T* holds → `Escalate`.
2. Else, if the **Close route** of *T* holds and every condition in it is
   verified `True` → `Close`.
3. Else → `Escalate`.

A condition that cannot be evaluated (field missing, lookup failed,
allowlist result `None`) is **not** verified. It never leads to `Close`.
This mirrors the playbook rule "if any criterion cannot be verified, do
not close".

Hard TP rules are the playbook's "Treat as TRUE POSITIVE" and "Escalate
immediately" items that can be checked from the alert or deterministic
Stage 1 (`alert`, `enrich`, `doc` in `docs/playbook-verifiability.md`).
"TP if not X" items that are only the negation of a Close condition need
no rule of their own: step 3 already escalates them.

## 4. Criteria that cannot be checked (decision D1)

`docs/playbook-verifiability.md` tags some FP criteria `no data`,
`not queried` or `agentic`. Under the playbooks' literal "all of the
following" wording they block Close for T1046, T1055.001, T1059.001,
T1071.001 and T1547.001.

* **B2 (primary):** such criteria are dropped from the Close route; the
  remaining verifiable conditions must all hold.
* **B2-strict (reported, not run):** literal reading. It equals B0
  (escalate all) on every technique whose Close route is blocked, so its
  scores are computed from B0 and B2 without a separate run.

The LLM configurations see the full playbook text, including the
criteria B2 drops. The thesis states this asymmetry: it favours B2.

## 5. Rules per technique

Rule IDs are stable; per-alert records list the IDs that fired.
"User-writable path" (UWP) means, case-insensitively: `\Users\`,
`\AppData\`, `\Temp\`, `\Windows\Temp\`, `%TEMP%`, `%TMP%`, `%APPDATA%`,
`%LOCALAPPDATA%`, `%USERPROFILE%`, `\ProgramData\` (writable by standard
users by default), `\Downloads\`, `\Desktop\`, `\Public\`.
"Shell parent" means `powershell.exe`, `pwsh.exe`, `cmd.exe`,
`wscript.exe`, `cscript.exe`, `mshta.exe` (Stage 1's `ANOMALOUS_PARENTS`).

### T1046 Network scan (Suricata)

Input: the scanner allowlist result of Stage 1 (structured, not the
evidence string).

| ID | Kind | Condition |
|---|---|---|
| N-TP1 | hard TP | Source IP is on no allowlist row (`source_allowlisted = False`) |
| N-TP2 | hard TP | Destination port is 445, 3389, 22, 5985 or 5986 **and** the port is outside the matched row's ports (decision D4) |
| N-C1 | Close | `all_conditions_met = True` (source IP, hostname, window, targets, ports of one row) |

Dropped (D1): "no exploitation follows" (`no data`). Never true in this
lab: "targets the Domain Controller" (no DC). Not used: "suspicious
parent of the scanning process" (`agentic`).

**D4.** The allowlist authorizes 445/3389 (health-check row) and 22 (DB
audit row). The playbook's "sensitive ports → TP" item and its
"authorized only if every column matches" rule then conflict. B2 lets a
full allowlist match override the sensitive-port item, because the row
names those ports explicitly.

### T1053.005 Scheduled task (Sysmon 1, `schtasks.exe`)

Parsed from `process.args`, or `process.command_line` when the alert has no
args (case-insensitive switches): task name `/tn`, action `/tr`, schedule
`/sc`. Allowlist facts come from deterministic Stage 1
(`integrations/task_allowlist.py`, ADR-017), which checks the task against
the PB-T1053.005 Step 6 table and reports each condition; the LLM
configurations receive the same result as an evidence line.

| ID | Kind | Condition |
|---|---|---|
| S-TP1 | hard TP | The `/tr` value contains a UWP path |
| S-TP2 | hard TP | `/tr` contains encoded PowerShell (`-e`, `-ec`, `-en…`/`-EncodedCommand` with a base64 argument, or `FromBase64String`) or a download cradle (`DownloadString`, `DownloadFile`, `DownloadData`, `Net.WebClient`, `Invoke-WebRequest`, `iwr`, `Invoke-RestMethod`, `irm`, `Start-BitsTransfer`, `bitsadmin`, `certutil … -urlcache`, `http://`, `https://`) |
| S-TP3 | hard TP | `/tn` impersonates a system task: equals or contains `WindowsUpdate`, `MicrosoftEdgeUpdate`, `GoogleUpdate`, `OneDrive`, `Defender`, `SystemUpdate` and is not an allowlist row |
| S-TP4 | hard TP | `/tn` looks random: matches `^[0-9a-f]{8,}$`, a GUID, or 8+ characters with no vowel |
| S-TP5 | hard TP | Stage 1: the task name is allowlisted but action or schedule differs from that row |
| S-C1 | Close | Stage 1: task name, action and schedule all match one row (name and schedule case-insensitive; action compared without quotes, whitespace collapsed, lower-cased). Without a Stage 1 result the condition is not verified |

Dropped (D1): the alternative Close route (signed executable, installer
with a matching installation, task name matching the product, task
visible in Task Scheduler), all `no data`. Not used: non-administrative
account (privilege `no data`), preceding Run key or LSASS alert
(`agentic`), task created on several hosts (`no data`).

S-TP4 is the only operational definition of "random-looking". The
replacement word `Job` of ADR-013 does not match it, so the scrubbing
neither creates nor removes this signal.

### T1003.001 LSASS memory (Sysmon 10)

Allowlist (PB-T1003.001): System32 `svchost.exe` or `wbem\WmiPrvSE.exe`
with a CallTrace of only `cimwin32`, `fastprox`, `framedynos`, `ntdll`,
`KERNELBASE` modules; Defender `MsMpEng.exe` at its install path, taken as
`C:\ProgramData\Microsoft\Windows Defender\Platform\<version>\` or
`C:\Program Files\Windows Defender\`. L-TP3 is evaluated only for sources
that are not allowlisted, so Defender's ProgramData path is no UWP hit.

| ID | Kind | Condition |
|---|---|---|
| L-TP1 | hard TP | Source image is not an allowlisted image at its expected path |
| L-TP2 | hard TP | CallTrace contains `comsvcs.dll`, `dbghelp.dll`, `dbgcore.dll`, `mimilib.dll`, `UNKNOWN`, or only `ntdll.dll` frames |
| L-TP3 | hard TP | Source is `rundll32`, `mimikatz`, `procdump`, `taskmgr`, or in a UWP |
| L-TP4 | hard TP | Parent (if Stage 1 found it) is a shell parent |
| L-TP5 | hard TP | `mimilib` or `sekurlsa` anywhere in the event |
| L-C1 | Close | Source allowlisted at its expected path, CallTrace within the allowlisted modules (not checked for `MsMpEng.exe`), and parent unknown or not a shell |

Not used: `.dmp` file creation (`not queried`).

### T1055.001 DLL injection (Sysmon 1, `mavinject.exe`)

| ID | Kind | Condition |
|---|---|---|
| D-TP1 | hard TP | Parent is a shell parent or any process that is not an App-V or Windows Installer component |
| D-TP2 | hard TP | DLL path in the command line is in a UWP |
| D-TP3 | hard TP | Target is `lsass.exe`, `winlogon.exe` or a security tool |
| D-C1 | Close | The playbook documents that the environment uses App-V (table "Site facts", a row whose fact names App-V with value `yes`), **and** the parent is `msiexec.exe` or an App-V client binary, **and** every injected DLL is under `C:\Program Files\` |

D-TP3 needs the target process name; mavinject alerts carry only a PID,
so it rarely applies. Without the App-V site fact D-C1 is false, so B2
escalates every T1055.001 alert. This is the playbook's own outcome
(`docs/playbook-verifiability.md`), not a B2 choice; see decision D3.

### T1059.001 Encoded PowerShell (Sysmon 1)

The `-enc` argument is base64-decoded (UTF-16LE) before matching.

| ID | Kind | Condition |
|---|---|---|
| P-TP1 | hard TP | Decoded payload contains a download cradle (S-TP2 list) or `IEX`/`Invoke-Expression` combined with a URL |
| P-TP2 | hard TP | Parent is `winword.exe`, `excel.exe`, `powerpnt.exe`, `outlook.exe`, `msaccess.exe` or `mspub.exe` |
| P-C1 | Close | Parent is a management tool listed in the playbook **and** the decoded payload equals a script listed in the playbook's known-good inventory |

Dropped (D1): "user is an administrator with documented need" (`no
data`), "no follow-on activity" (`agentic`/`no data`). P-C1 needs the
playbook inventories of decision D2; until they exist it is never true.

### T1071.001 C2 over HTTP (Suricata)

| ID | Kind | Condition |
|---|---|---|
| H-TP1 | hard TP | User agent equals a known malware string from the playbook (`HttpBrowser/1.0`, `Wget/1.9+cvs-stable`, or contains `<\|>`) |
| H-TP2 | hard TP | Suricata category is "A Network Trojan was detected" |
| H-C1 | Close | Destination IP is internal (RFC 1918) **and** the source is on the playbook's red-team host list **and** the user agent is in the playbook's authorized tool inventory |

Dropped (D1): "one-time burst, no recurrence" (`no data`). Not used:
threat intel (`no data`), beaconing parent (`agentic`). H-C1 needs the
lists of decision D2.

`ATK-T1071.001-2`, which the LLM closed 15/15 times with the playbook,
has an internal destination but no source on any red-team list, so B2
escalates it.

### T1547.001 Run key (Sysmon 13)

| ID | Kind | Condition |
|---|---|---|
| R-TP1 | hard TP | Registry value data points to a UWP |
| R-TP2 | hard TP | Writer is `powershell.exe`, `pwsh.exe`, `cmd.exe` or `reg.exe` ("without a prior installer event" cannot be checked deterministically, so the writer alone decides) |
| R-TP3 | hard TP | Value name looks random (S-TP4 definition) |
| R-C1 | Close | Value data under `C:\Program Files\` or `C:\Program Files (x86)\`, writer is `msiexec.exe` or `setup.exe`, and value name is in the playbook's known-product list |

Dropped (D1): vendor signature and the matching installation record (`no
data`). R-C1 needs the product list of decision D2. `\ProgramData\` is a
UWP (section 5), so the playbook's "Program Files or ProgramData" is
narrowed to Program Files.

### Alerts of other techniques

`Escalate`, rule ID `X-DEFAULT`.

### Site tables B2 reads (decision D2)

The PB-T1053.005 Step 6 table is read by Stage 1, not by B2 (ADR-017). For
the tables below, B2 reads the first Markdown table after each marker. A missing table
reads as empty, so the Close route that needs it never holds. Columns are
matched by header name, ignoring case and any parenthesised suffix.

| Playbook | Marker | Columns used |
|---|---|---|
| PB-T1055.001 | `### Site facts` | Fact, Value |
| PB-T1059.001 | `### Authorized management tools` | Process |
| PB-T1059.001 | `### Known-good scripts` | Decoded command |
| PB-T1071.001 | `### Red-team hosts` | Source IP (address or CIDR) |
| PB-T1071.001 | `### Authorized automation user agents` | User agent |
| PB-T1547.001 | `### Known products` | Value name |

Source IPs are compared through the benchmark's pseudonymizing proxy, as
the T1046 allowlist is, so replayed alerts are checked against real
addresses. "Internal" means RFC 1918 only: the public pseudonyms
(203.0.113.0/24) are not internal although Python's `is_private` says so.

## 6. Open decisions (must be settled before the first B2 run)

| ID | Question | Proposal |
|---|---|---|
| D1 | Drop FP criteria that cannot be checked, or apply them literally? | Drop for B2; report B2-strict from B0 (section 4) |
| D2 | PB-T1059.001, PB-T1071.001 and PB-T1547.001 have no site inventory (known-good scripts, management tools, red-team hosts, authorized user agents, known products), so their Close routes can never hold | Add the inventories to the playbooks **before** collecting these techniques, as was done for PB-T1053.005 (ADR-014). Benign scenarios are then designed against the inventory rows. The LLM sees the same tables |
| D3 | PB-T1055.001 cannot close in a lab without App-V, yet benign mavinject runs would be labelled Close | Either document an App-V site fact in the playbook before collection, or collect no benign T1055.001 and say so |
| D4 | T1046 sensitive ports inside an allowlisted row | The full allowlist match wins (section 5) |

D1–D4 were accepted as proposed on 2026-12-13. For D3 the choice between
the two options is still to be made before T1055.001 is collected; the
code covers both.

**D5 (settled: option a, ADR-017): the LLM never saw the PB-T1053.005 allowlist.** The verdict
prompt receives only the playbook's "TP vs FP escalation criteria"
section, cut at 1500 characters (`agent/verdict/evaluator.py`). The task
allowlist is in Step 6, outside that section, and Stage 1 has no task
allowlist check (it has one for T1046). B2 reads the table; C3 and C4 see
only the sentence "matches one allowlist row (Step 6)". The same will hold
for the D2 tables unless they are placed inside the criteria section or
checked by Stage 1. Options: (a) a deterministic Stage 1 check that
reports, per allowlist row condition, whether the task matches (as for
T1046), giving the LLM and B2 the same facts; (b) state the asymmetry as a
limitation. Option (a) was chosen and implemented: Stage 1 now reports the
check for every T1053.005 alert, and B2 reads that result. The D2 tables
need the same treatment before those techniques are collected; until a
table has a Stage 1 check, B2 reading it directly is an asymmetry that
the thesis must state.

## 7. Implementation

* `agent/verdict/rule_baseline.py`: one function per technique and the
  procedure of section 3; returns the verdict and the fired rule IDs.
* Stage 1 exposes its structured results (parent process dict, allowlist
  result) in a new `FactFindingOutput` field that is **not** rendered
  into any prompt. A test asserts that the C3 prompt is byte-identical
  before and after the change, so C3 results stay comparable.
* Allowlist tables are read from the playbook files; lists written in
  playbook prose (LSASS allowlist, malware user agents) are constants in
  code, and a test asserts each constant appears in its playbook.
* Ablation config `rule_baseline_b2`: deterministic Stage 1, enrichment
  on, severity off, no LLM. It goes into the same `FREEZE_COMMIT` as the
  prompts and playbooks.
* Tests: one positive and one negative case per rule ID; changing
  severity, risk score or `alert_id` never changes a B2 verdict; an
  unverifiable condition never yields `Close`.

## 8. Integrity statement

This specification was written on 2026-12-13, after the 18 dev alerts and
their labels existed and before B2 was run on any data. Its author knew
the dev labels, so dev scores of B2 are not an unbiased estimate; the
holdout score, taken once after the freeze, is. On the 16-alert benchmark
B2 can only use alert fields (no telemetry) and the benign samples are
hand-written (ADR-015); any B2 number on it goes to the appendix with
that caveat.
