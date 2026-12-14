# Architectural Decision Records & Scope Cuts

This document logs key architectural choices, trade-offs, descoped items, and detection telemetry resolutions during the development of the LLM Alert Triage system.

---

## 📑 Architectural Decision & Scope-Cut Log

| ID | Feature / Component | Initial Status | Descoped / Modified | Rationale |
|---|---|---|---|---|
| ADR-001 | Single-Agent Triage | Proposed | Descoped | A single LLM prompt trying to perform telemetry gathering AND verdict assessment hallucinated event evidence. Split into Stage 1 (Fact-Finding) and Stage 2 (Verdict). |
| ADR-002 | Autonomous Remediation | Considered | Descoped | Direct host isolation or account disabling via LLM was deemed high risk for production. System focuses exclusively on triage recommendation (`Escalate` vs `Close`). |
| ADR-003 | Full Graph DB Context | Considered | Simplified | Querying Neo4j for full process graph introduced latency. Replaced with windowed Elasticsearch event aggregation around alert timestamp ($\pm 5$ minutes). |
| ADR-004 | Fine-Tuning Local Models | Considered | Replaced by RAG | RAG with response playbooks yields better explainability and easier updates than static weights fine-tuning. |
| ADR-005 | Schema Architecture & `SecurityAlert` Replacement | Proposed | Modified / Adopted | Replaced flat `SecurityAlert` (with untyped `raw_event: Dict[str, Any]`) with `NormalizedAlert` using an Envelope + 3 Optional Context Blocks (`ProcessContext`, `RegistryContext`, `NetworkContext`). |
| ADR-006 | Three-Tier Telemetry Field Taxonomy | Proposed | Adopted | Established strict boundaries across Envelope, Technique-Specific, and Enrichment-Only fields, defining exact query obligations for the Fact-Finding Agent. |
| ADR-007 | SIEM Detection Rule-Drift & Telemetry Ingestion | Discovered | Resolved | Resolved discrepancies between `.ndjson` rule definitions and live Kibana documents (`SourceImage` vs `process.name`, missing `user.name` in Event 10, subtechnique truncation, Suricata host blindspot). |
| ADR-008 | Sequential Worker Queue vs Concurrent BackgroundTasks | Proposed | Adopted | Fast 202 Accepted return with a sequential FIFO queue worker to prevent local Ollama daemon crashes under concurrent alerts. |
| ADR-009 | T1053.005 Pilot: Data-Collection Rules | Discovered | Adopted | Frozen rule revision, lower-case `host.name`, subtechnique location, identity scrubbing, alert latency and the task-name confound found during the 2026-12-04 pilot. |
| ADR-010 | T1046 Pilot: Dev Runs (2026-12-08) | Discovered | Adopted | Dev ran on 08/12 instead of 03/12; Suricata alerts are filtered by `source.ip`; rule identity is `rule_id` + `created_at`, not `revision`; b01/b03 held out as ambiguous; r04 recorded as a detection gap. |
| ADR-011 | T1046 Allowlist Amended After the Dev Runs | Discovered | Adopted | b01/b03 returned to the dataset after the PB-T1046 allowlist was amended post hoc; labelled `label_confidence = medium` with `authorization_recorded_after_run`. Supersedes the "labels held back" part of ADR-010. |
| ADR-012 | T1053.005: KQL → EQL Rule Switch (2026-12-04) | Discovered | Adopted | KQL wildcards are case-sensitive, so b03 (`ONLOGON`) raised no alert; a new case-insensitive EQL rule (`b45f0907-…`, created 2026-12-04T08:34:15Z) replaced the KQL rule (`ecc7ff67-…`). Dev uses both rules (marked per row by `detection_rule`); holdout uses the EQL rule only. The KQL rule produced no alert after the switch. |
| ADR-013 | Technique-ID Tokens Scrubbed at Replay Time | Discovered | Adopted | The r03 task names `T1053_005_OnLogon` / `T1053_005_OnStartup` (Atomic #1 has no task-name input) survived the sanitizer and revealed the label. The replay sanitizer now replaces technique-ID tokens outside the rule-definition paths with the fixed word `Job`; `check_leakage.py` flags them. Results computed before this commit are not comparable. |
| ADR-014 | T1053.005: Allowlist Row Added Before Run b02 (2026-12-09) | Discovered | Adopted | `InventoryAgent` (`ONSTART`) was added to the PB-T1053.005 allowlist in `d9f3b4c`, pushed 79 s before b02 ran, so b02 is `label_confidence = high`. b02 tests only the allowlist branch of the FP criteria; the installer branch is not evaluated (limitation). r04 recorded as `manual_lab_test` adapted from Atomic #7. |
| ADR-016 | B2 Rule-Based Triage Baseline | Proposed | Adopted | Fixed rules written from the playbooks, fed the same deterministic Stage 1 evidence as C3, so that B2 vs C3 isolates the LLM reasoner and C3 vs C4 the agentic investigation. Specification and decisions D1–D5: `docs/baseline-b2.md`. Frozen with the prompts and playbooks. |
| ADR-017 | Stage 1 Task-Allowlist Check; No Lab Access From Tests | Discovered | Adopted | The verdict prompt holds only a playbook's TP/FP section, so the LLM never saw the PB-T1053.005 Step 6 allowlist. Stage 1 now reports, per condition, whether a schtasks alert matches it (as for T1046); B2 reads the same result. `.env` is loaded only by the harness CLI, and `tests/conftest.py` blocks `.env` and non-loopback connections. C3/C4 results from before are not comparable for T1053.005 alerts. |
| ADR-018 | Reasoning, Evidence and Trace Kept per Alert and Run | Discovered | Adopted | Multi-run files kept only decision and confidence per alert, so the dev run of 2026-12-13 (B2, C3, C4) could not show why C3/C4 closed five attacks or what the agent found. Every run now keeps reasoning, risk factors, the Stage 1 evidence lines and the agentic trace; `analyze_ablation.py` prints them for wrong decisions. |
| ADR-019 | Pseudonyms for Identities Found Only by Enrichment; Agent Tools Offered per Alert | Discovered | Adopted | Enrichment results passed real host names, users and IPs the alert did not contain (the victim host, resolved from a Suricata alert's IP, reached the agent and the Stage 2 summary) and were not scrubbed of lab artifacts (`C:\AtomicRedTeam\atomics`). The harness proxy now gives them pseudonyms and scrubs every result. The agent is offered only the tools and values that exist for the alert, and a one-item list or an empty value is read as the value or the default. C1+E, C3 and C4 results from before are not comparable. |
| ADR-020 | Stage 2 Instruction: How the Playbook Criteria Combine | Proposed after the dev runs | Adopted as ablation; primary configurations run without it | C3 and C4 closed the same five dev attacks while naming the failed condition. An instruction restating the playbooks' "any TP / all FP" logic was added (`criteria_rule`). On dev (`dev_2026-12-13d`) it moved errors from misses to false alarms without improving discrimination (C3 kappa 0.444 to 0.222). Declared before holdout: the primary C3/C4 run without it; `full_pipeline` and `full_pipeline_agentic` (with it) are reported as its ablation. Not changed again. |

---

## 🏛 Architecture Principles

1. **Strict Stage Separation**: Stage 1 Fact-Finding Agent produces unbiased telemetry summaries without diagnostic judgment.
2. **Schema Enforcement**: All inter-agent and output communications must conform to Pydantic JSON schemas. Untyped dictionaries (`Dict[str, Any]`) are prohibited across pipeline boundaries.
3. **Fail-Safe Triage**: Any pipeline error or output schema parsing failure defaults to `Escalate` with a high severity alert to SOC analysts.
4. **Adversarial Resilience**: Alert input fields must be sanitized before prompt insertion to prevent prompt injection attacks.

---

## 🔬 Detailed Decision Records

### ADR-005: Schema Modularization & Replacement of `SecurityAlert`

* **Context:**
  The initial data model ([`agent/schemas/triage_schema.py`](file:///c:/Users/Huy/Desktop/llm-alert-triage/agent/schemas/triage_schema.py)) defined a flat `SecurityAlert` with non-optional `host_name: str`, `user_name: str`, and an untyped `raw_event: Dict[str, Any]`. Auditing the 8 live SIEM samples in [`docs/samples/`](file:///c:/Users/Huy/Desktop/llm-alert-triage/docs/samples/) revealed that raw alerts split into two non-overlapping telemetry families:
  1. **Host-origin (Sysmon):** Rich in process trees, hashes, registry changes, and memory access masks.
  2. **Network-origin (Suricata IDS):** Pure packet flow observations (`source.ip`, `destination.ip`, `user_agent`, signature) with **zero process or host identity**.
* **Decision:**
  Adopt [`NormalizedAlert`](file:///c:/Users/Huy/Desktop/llm-alert-triage/agent/schemas/triage_schema.py) as the canonical input schema, replacing `SecurityAlert` outright:
  * **Common Envelope:** Holds metadata universal to all alerts (`alert_id`, `rule_uuid`, `rule_id`, `rule_name`, `severity`, `risk_score`, `timestamp`, `host_name`, `user_name`, `telemetry_source`, `event_code`, `reason`).
  * **Modular Context Blocks:** Only populated when relevant:
    * `process_context`: Handles Process Creation (Event 1), Network Connections (Event 3), LSASS Memory Access (Event 10), and Registry edits (Event 13).
    * `registry_context`: Handles Registry Run key additions/modifications (Event 13).
    * `network_context`: Handles Sysmon network sockets (Event 3) and Suricata alerts.
  * **ETL Ingestion Engine (`from_raw_alert`):** Traverses hybrid Kibana signals (which mix flat dotted keys like `kibana.alert.uuid` with nested ECS dicts like `{"event": {"code": 1}}`) and safely normalizes them without runtime crashes.
  * **Backwards Compatibility:** Maintained `SecurityAlert = NormalizedAlert` alias so existing unit tests and orchestrator components continue to function seamlessly.

---

### ADR-006: Three-Tier Telemetry Field Taxonomy (Enrichment Boundary)

* **Context:**
  A major failure mode in LLM triage systems is confusing data *already present* in the trigger alert with data that *must be enriched* from surrounding logs. Trying to extract non-existent fields causes prompt hallucinations.
* **Decision:**
  Every telemetry attribute across the triage lifecycle is formally partitioned into three operational tiers (detailed in [`docs/alert-schema-audit.md`](file:///c:/Users/Huy/Desktop/llm-alert-triage/docs/alert-schema-audit.md)):
  1. **Envelope (Universal Header):** Root fields present in all alerts. Directly parsed by `from_raw_alert`.
  2. **Technique-Specific (Intra-Alert Evidence):** High-signal fields present inside the triggering alert document for specific event codes (e.g., `winlog.event_data.TargetImage` for LSASS; `registry.data.strings` for Run Keys).
  3. **Enrichment-Only (Active Fact-Finding Requirements):** Essential forensic context **absent from the triggering alert** that the Stage 1 Fact-Finding Agent must actively query:
     * *Parent Process Telemetry:* Sysmon Events 3, 10, and 13 do not capture parent processes. The agent must query Event 1 process creation events within a $\pm 5$-minute window using `process.pid` or `process.entity_id`.
     * *Host Identity for Network IDS:* Suricata alerts contain IP addresses but no hostname. The agent must resolve IP $\to$ Host via DHCP/Asset logs.
     * *Process Command Lines & Hashes for Non-Creation Events:* Events 3, 10, and 13 omit CLI tokens and hashes, requiring temporal correlation with process spawn events.
     * *IP Reputation & User Privileges:* Outbound external IPs and user accounts must be checked against threat intel APIs and Active Directory groups.

---

### ADR-007: SIEM Detection Rule-Drift & Telemetry Ingestion Resolutions

* **Context:**
  Cross-referencing production SIEM rule definitions ([`config/rules_tight.ndjson`](file:///c:/Users/Huy/Desktop/llm-alert-triage/config/rules_tight.ndjson)) against live alert documents ([`docs/samples/`](file:///c:/Users/Huy/Desktop/llm-alert-triage/docs/samples/)) uncovered four silent detection bugs:
  1. **LSASS Process Name vs. `SourceImage` (`T1003.001`):** `rules_tight.ndjson` specified `"exclusions": ["process.name: Taskmgr.exe"]`, but raw Windows Event 10 queries check `winlog.event_data.SourceImage: *taskmgr.exe`. Normalization bridges both layers by mapping `SourceImage` to `process.executable` and `process.name`.
  2. **Missing `user.name` on LSASS Alerts (`T1003.001`):** In live Event 10 logs, ECS `user` only contains `{"id": "S-1-5-18"}`. The actual human username resides in `winlog.event_data.SourceUser: "DESKTOP-THONLNR\victim"`. `from_raw_alert()` implements an explicit fallback to ensure `user_name` is never lost.
  3. **Subtechnique Truncation (`T1003.001` & `T1547.001`):** In several Kibana alert exports, the threat framework array defined technique IDs (`T1003`, `T1547`) with empty `subtechnique: []` arrays, even though rule names and descriptions explicitly referenced `T1003.001` and `T1547.001`. A regex fallback `(T\d{4}\.\d{3})` was integrated into `from_raw_alert()` to recover subtechniques for accurate playbook retrieval.
  4. **Suricata Host Blindspot:** Suricata alerts omit `host` entirely. The schema makes `host_name: Optional[str]` to prevent validation crashes and flags host resolution as an active enrichment query.

---

### ADR-008: Sequential Worker Queue vs Concurrent BackgroundTasks for Local LLM Triage

* **Context:**
  A complete two-stage LLM triage cycle with `llama3:8b` takes approximately 25–40 seconds per alert. Standard Elasticsearch/Kibana alert webhook connectors timeout after 10–15 seconds. If the API processes webhooks synchronously, Kibana marks the webhook as failed, aborts the action, and triggers retry storms.
  Furthermore, standard FastAPI `BackgroundTasks` executes concurrent coroutines/threads for every incoming request. Because local Ollama (`localhost:11434`) utilizes full GPU/CPU hardware acceleration, concurrent LLM inference requests cause severe VRAM thrashing, context allocation errors, and timeout cascades.
* **Decision:**
  1. **Immediate HTTP 202 Accepted:** `POST /webhook/alert` validates secret authentication and payload integrity, registers the `alert_id` in an idempotency cache, and returns HTTP 202 Accepted in under 50ms.
  2. **Single-Worker Sequential FIFO Queue:** A dedicated background daemon thread (`SequentialTriageWorker`) consumes tasks from a thread-safe `queue.Queue()`. Alerts are processed strictly one-by-one, ensuring Ollama's local compute pipeline operates at optimal throughput without memory contention or timeout drops.
  3. **Idempotency & Deduplication:** Any duplicate alert received while another is pending or recently processed is immediately recognized and acknowledged with `deduplicated: true`, preventing redundant LLM calls and eliminating duplicate Discord notification spam.

---

### ADR-009: T1053.005 Pilot — Data-Collection Rules (2026-12-04)

* **Rule is frozen during collection.** The T1053.005 rule runs at `kibana.alert.rule.revision = 0`, `rule.version = 1`, interval 5 minutes, look-back `from: now-6m`. It is not edited while data is being collected; `scripts/export_alerts.py` prints `rule.revision` for every exported alert so a change would be visible.
* **Subtechnique location.** `kibana.alert.rule.parameters.threat[].technique[].id` holds the parent technique (`T1053`); `T1053.005` is only in the nested `subtechnique[]` array. Filters therefore never select alerts by `technique.id`, which would miss subtechnique alerts.
* **Host name case.** `host.name` in alerts is lower-case (`desktop-thonlnr`) while `winlog.computer_name` and `host.hostname` stay upper-case. Elasticsearch `term` filters are case-sensitive, so the export script lower-cases the host argument.
* **Lab identity in free text.** The lab user (`victim`) also appears in `process.working_directory`, `winlog.event_data.ParentUser`, `SourceUser` and `message`, and the Kibana NAT URL appears in `kibana.alert.rule.meta` / `rule.parameters.meta`. The replay harness sanitizer removes the meta blocks and replaces every occurrence of the real host, user and IP values with their pseudonyms (`_scrub_free_text`); JSON files are never edited by hand. `scripts/check_leakage.py` verifies the result.
* **Failed run kept on record.** Run `T1053.005-r02` produced no telemetry because the Elastic Agent was rejected with HTTP 401 (see `docs/lab-notes.md`); `T1053.005-r02b` is the re-run. Both rows stay in `collection_log.csv`.
* **Alert latency.** `event.ingested` trails the event by about 10 s, and the alert appears about 2 min 3 s after `kibana.alert.original_time`. Waiting 6 minutes after `ended_utc` before exporting is sufficient. Export window: `started_utc − 2 min` to `ended_utc + 8 min`.
* **Task-name confound.** Attack runs create tasks with `cmd.exe /c schtasks`, task name `spawn` and action `cmd.exe`; benign runs use meaningful names and `powershell.exe -File` actions. A model could learn to separate the classes by task name instead of by authorization. Hard case `r07` (allowlisted name, different action) tests for this, and the allowlist in `PB-T1053.005` requires name, action and schedule to match together.

---

### ADR-010: T1046 Pilot — Dev Runs (2026-12-08)

* **Schedule.** The dev runs happened on 2026-12-08 (15:19–15:59 UTC) instead of 2026-12-03. The holdout runs (r05, b04, r06, b05) take place on a different night; the date is recorded when it is fixed.
* **Export filter.** Suricata alerts carry no `host.name` (Bug 4 in `docs/alert-schema-audit.md`), so `scripts/export_alerts.py` now filters on `source.ip` when the host argument is an IP address and on lower-case `host.name` otherwise. The window is unchanged (`started_utc − 2 min` → `ended_utc + 8 min`).
* **Rule identity.** The T1046 alerts report `kibana.alert.rule.revision = 0` although the runbook expected revision 5. The rule has the same `rule_id` (`e8aefbbb-3db9-4680-a706-862226d26ea4`) and `parameters` identical to `docs/samples/T1046.json` (revision 4), but `created_at = updated_at = 2026-12-03T13:19:47Z`: it was re-created, which resets the counter. The identity marker for a rule is therefore `rule_id` + `created_at`/`updated_at`, not the revision number. The T1053.005 query rule was re-created at 13:19:53Z the same day, consistent with a bulk re-import after the ELK snapshot restore. The holdout night must show the same `rule_id` and `created_at`.
* **Alert counts** (read-only recount, same filter as the export): r02 = 6, b01 = 5, r03 = 6, b03 = 6, r04 = 0. At most two alerts per run are exported (`MAX_PER_RUN`). b03 has no alert on 445/3389, so r04 did not leak into it.
* **Labels held back.**
  * b03 (`nmap -sT`, change request CR-2026-1208): the CR is not in the repository or its history, so there is no evidence it existed before the run (2026-12-08T15:50:23Z). Moved to `data/ambiguous/`, `label_confidence = low`, no ground-truth row.
  * b01 (inventory nmap from 192.168.75.11): the source IP is on the allowlist, but the committed allowlist (2026-12-04) allows `Daily 19:00–21:00` and ports `1-1024`. b01 ran at 15:34Z and alerted on ports 3306, 5432, 5800, 1433, 1521. Not every allowlist column matches, so b01 is also in `data/ambiguous/`. Changing the allowlist after the run was rejected: authorization must be committed before the run.
  * Consequence: the dev split has attack rows only (r02, r03); it has no benign rows until a benign run with committed authorization is collected.
* **Detection gap: T1046 horizontal subnet scan (r04).** Atomic T1046 #10 scanned 192.168.75.1–254 on 445/3389 and produced no alert. Suricata saw only the flows to 192.168.75.11 (445 and 3389, 5 SYN packets each, `syn_sent`, `alerted = false`; `docs/evidence/T1046-r04_suricata_flows.json`); the other 252 addresses are outside the sensor's view, and one connection per port is below the threshold of every ET SCAN signature. Decision: keep r04 as `alert_fired = false`, do not re-run it, do not change rules or Suricata during the pilot. After the pilot, consider a threshold rule on Suricata flow events (one `source.ip` reaching ≥ N distinct `destination.ip` per minute); it counts as a new rule revision and applies only to scenarios collected afterwards. r04 is 1 of 10 runs without an alert (the pilot allows 3) and belongs in the evaluation chapter's limitations (2-VM lab, sensor on the ELK host).
* **Open: `labrun.ps1` display issues.** The `command` column shows wrongly nested quotes (r02 ran `nmap -p '1433,3306,5432,5601,9200' 192.168.75.11`) and `dst_host` defaults to `elk-01` while the real hostname is `elk-siem`. Fix before the holdout night or keep and annotate — to be decided; until then the `notes` of the affected runs carry the real values.

---

### ADR-011: T1046 Allowlist Amended After the Dev Runs (2026-12-08)

* **Decision.** All collected T1046 alerts are needed for the dataset, so the b01 and b03 alerts that ADR-010 held back as ambiguous are back in `data/benign_scenarios/` with `expected_verdict = Close`, and the PB-T1046 allowlist was amended to match what the lab activity actually was. ADR-010's bullet "Labels held back" and `data/ambiguous/` no longer apply.
* **Changes to `playbooks/PB-T1046-network-scan.md`.**
  * Inventory scan: window `Daily 19:00–21:00` → `Daily 12:00–16:30` (the lab collection window, 19:00–23:30 VN time); ports `1-1024` → `1-1024, 1433, 1521, 3306, 5432, 5800` (the service ports an `nmap` top-1000 scan reaches). WinRM 5985 stays out of scope.
  * New row `DB audit (nmap -sT), CR-2026-1208`: source 192.168.75.12 (desktop-thonlnr), target 192.168.75.11, ports `22, 1433, 3306, 5432`, window `Tue 15:45–16:00`. The sentence "never an authorized scanner" became "authorized only for the change-ticket row".
  * `tests/test_scanner_allowlist.py` follows the table (new `IN_WINDOW`, third row, victim only authorized inside the CR row).
* **This is not contemporaneous evidence.** The allowlist was edited after the runs (commit time of this change, 2026-12-08, later than b01 15:34:49Z and b03 15:50:23Z). The ground-truth rows therefore carry `label_confidence = medium` and `authorization_recorded_after_run = true`; they can be excluded in an analysis. The b03 row's window `15:45–16:00` and the CR number come from the lab operator; the CR document itself is not in the repository and no timestamp was backdated.
* **Effect on Stage 1 evidence.** All four benign alerts now report `All playbook Step 4 conditions met: yes`; the four attack alerts report none met. For r02/r03 the source 192.168.75.12 is now "allowlisted" by the CR row but outside its window, so their evidence changes from "NOT on the allowlist" to "window: no". Results computed before this commit are not comparable with results after it.
* **Limitations to state in the evaluation chapter.** (1) The b03 label is decided by a time-of-day window: r03 (attack, RustScan, 15:41Z) and b03 (benign, nmap -sT, 15:50Z) share source, target and ports, so the allowlist lookup, not the traffic, separates them. (2) The window and port amendments fit the lab activity that was collected. (3) From the holdout night on, the allowlist must be committed **before** the first run (work.md section 8), so holdout rows can use `label_confidence = high`.

---

### ADR-012: T1053.005 — KQL → EQL Rule Switch (2026-12-04)

* **What failed.** The first b03 run (`IT-LogonCleanup`, `/sc ONLOGON`) raised no alert under the KQL rule. Its query is `process.command_line: (*onlogon* OR *onstart* OR *ONCE* OR *DAILY*)`; KQL wildcard matching is case-sensitive, so `*onlogon*` does not match `ONLOGON` (while `*ONCE*` / `*DAILY*` do match the upper-case `ONCE` / `DAILY` that r02b and b01 used). The run is recorded as `alert_fired = false` and is not deleted from `collection_log.csv` (that file lives on the lab host, not in the repository, so this entry could not be checked against it from here); there is no alert file for it.
* **New rule, not a revision.** An EQL rule "Suspicious Scheduled Task Creation (EQL)" was created at **2026-12-04T08:34:15Z** (`created_at = updated_at = 2026-12-04T08:34:15.436Z`, `revision = 0`, `version = 1`): `rule_id = b45f0907-0af2-4cff-baf7-aeff136231c7`, `uuid = 8dd92b5d-1581-4c29-8894-46ce1d69ffc5`. The condition is `process.command_line : ("*onlogon*", "*onstart*", "*once*", "*daily*")` with the same parent exclusions (`svchost.exe`, `taskhostw.exe`); the EQL `:` operator is case-insensitive. The KQL rule (`rule_id = ecc7ff67-6011-4518-b73b-49be37ad6038`, `uuid = 8c6714b0-6c6d-4b13-bbdc-ce0cd478796a`, created 2026-12-03T13:19:53.946Z) is a different rule. The point of ADR-009 that "the rule is frozen during collection" therefore holds per rule only; for T1053.005 as a whole it no longer holds from 2026-12-04T08:34:15Z. As in ADR-010, rule identity is `rule_id` + `created_at`, not `revision`.
* **Which run used which rule.**

  | Run | Kind | Rule | Alert time (UTC) | Alerts |
  |---|---|---|---|---|
  | r02b | attack | KQL `ecc7ff67-…` | 2026-12-04T04:50:28Z | 1 |
  | b01 (NightlyBackup, DAILY) | benign | KQL `ecc7ff67-…` | 2026-12-04T08:05:34Z | 1 |
  | b03 (first run, ONLOGON) | benign | KQL `ecc7ff67-…` | none | 0 (`alert_fired = false`) |
  | b03_r2 (IT-LogonCleanup, ONLOGON) | benign | EQL `b45f0907-…` | 2026-12-04T08:36:58Z | 1 |
  | r03 (OnLogon + OnStartup, `cmd.exe /c calc.exe`) | attack | EQL `b45f0907-…` | 2026-12-04T08:42:04Z | 2 |
  | b04 (LogRotate, DAILY) | benign | EQL `b45f0907-…` | 2026-12-04T08:53:36Z | 1 |
  | b05 (PatchReboot, ONCE) | benign | EQL `b45f0907-…` | 2026-12-04T08:55:57Z | 1 |
  | r07 (hard case: NightlyBackup + DAILY, action `C:\Users\Public\backup.ps1`) | attack | EQL `b45f0907-…` | 2026-12-09T08:43:35Z | 1 |
  | r04 (manual run adapted from Atomic #7: `SyncHelper`, DAILY, base64 payload read from the registry) | attack | EQL `b45f0907-…` | 2026-12-09T15:44:55Z | 1 |
  | b02 (InventoryAgent, ONSTART, `/ru SYSTEM`; ADR-014) | benign | EQL `b45f0907-…` | 2026-12-09T15:54:57Z | 1 |

* **Decision for dev.** r02b and b01 (KQL) stay in the dev set: their command lines (`/SC ONCE`, `/sc DAILY`) match both rules, so the EQL rule would have alerted on them too. Each T1053.005 ground-truth row carries `detection_rule` (`kql_ecc7ff67` or `eql_b45f0907`) so the two rules can be separated in an analysis. The lab-collected T1053.005 dev split is 10 alerts: 5 attack (r02b, r03 ×2, r07, r04) and 5 benign (b01, b03_r2, b04, b05, b02); r04 and b02 were added later on 2026-12-09 (ADR-014), so the split was 8 alerts when this ADR was first written; the two older alerts from 2026-07 (`attack_T1053.005_scheduled_task.json`, `benign_T1053.005_updater_task.json`) stay in `ground_truth.jsonl`. b04 and b05 were planned as holdout in the collection plan but were collected on the dev night with the EQL rule and are used as dev; the holdout benign set needs new b04/b05-style runs.
* **Decision for holdout.** The T1053.005 holdout uses the **EQL rule only**, and each exported alert must show `rule_id = b45f0907-…` and `created_at = 2026-12-04T08:34:15.436Z`. No KQL alerts, and no further rule edits after the switch.
* **Were both rules enabled at the same time? No evidence of it.** A read-only count on 2026-12-09 found **0 KQL alerts** (`ecc7ff67-…`) with `kibana.alert.original_time` after 2026-12-04T08:34:15Z on `desktop-thonlnr`, so there are no duplicates to leave out. The r03 commands (`/sc onlogon`, `/sc onstart`) and r07 (`/sc DAILY`) all match the KQL query, so the KQL rule was not running at 08:42Z on 04/12 and 08:43Z on 09/12. Whether the KQL rule is *currently* enabled could not be read: the Kibana rules API returned 403 for the pipeline's API key and the event log was not readable. This is inferred from the missing alerts, not confirmed in Kibana.
* **Alerts not exported.** The recount finds 8 EQL alerts since 08:34:15Z; 6 are in the dataset. The other two have the command lines of b03_r2 (08:36:05Z, `IT-LogonCleanup`) and b04 (08:50:15Z, `LogRotate`), earlier than the exported ones. They are not part of the dataset; which `collection_log.csv` run they belong to is to be confirmed.
* **Authorization evidence is contemporaneous.** The PB-T1053.005 allowlist (4 rows: `NightlyBackup`, `IT-LogonCleanup`, `LogRotate`, `PatchReboot`; name, action and schedule must all match) was committed in `a20666e` (2026-12-04T05:36:39Z), before the first benign run (08:05Z), and was unchanged until `d9f3b4c` added a fifth row (`InventoryAgent`, ADR-014). b01, b03_r2, b04 and b05 each match one row on all three columns, so their rows carry `label_confidence = high` and no `authorization_recorded_after_run` (contrast ADR-011). r07 matches the name and schedule of the `NightlyBackup` row but not its action, so it is not authorized.
* **Limitations.** (1) The dev split spans two rules. (2) b03's first run is a detection gap of the KQL rule, not a missing benign sample: the same activity was re-run under the EQL rule (b03_r2). (3) Attack and benign tasks still differ by name and action (ADR-009 task-name confound); r07 is the only case that separates the two by action alone.

---

### ADR-013: Technique-ID Tokens Scrubbed at Replay Time (2026-12-09)

* **What was found.** After `ReplayHarness._sanitize_benchmark_alert`, both r03 alerts (`ATK-T1053.005-r03-OnLogon`, `-OnStartup`) still contained the ATT&CK ID in the task names `T1053_005_OnLogon` / `T1053_005_OnStartup`: 6 strings per alert in 5 fields (`process.args`, `process.command_line`, `process.parent.args`, `process.parent.command_line`, `message`; the parent command line chains both tasks, so each alert also shows the other task's name). Attack alerts carried the token and no benign alert did, so it revealed the label. `scripts/check_leakage.py` missed it because its `BAD` pattern had no technique-ID term, although `DATA_COLLECTION_PLAN.md` section 4 forbids `T1xxx` in host, user, command line and path. The checker now flags it (`(?<![A-Za-z0-9])T1\d{3}(?:[._]\d{3})?`; no trailing `\b`, because a task name such as `T1053_005_OnLogon` continues with `_`); before the sanitizer change it reported 12 leaks on the dev split, both r03 alerts only.
* **Why a sanitizer and not a re-run.** The Atomic Red Team test T1053.005 #1 has no input argument for the task name, so a re-run through the Atomic would create the same name again. The alert files are never edited by hand (ADR-009). The sanitizer already scrubs the lab host, user and IPs at replay time (same mechanism, `_scrub_free_text`), so the token is handled the same way and the files on disk stay unchanged.
* **The change.** `ReplayHarness._scrub_technique_ids`, called at the end of `_sanitize_raw_kibana_source`, replaces every technique-ID token (`T1053`, `T1053.005`, `T1053_005_OnLogon`, …) in every string of a raw Kibana alert with the fixed word **`Job`** (`T1053_005_OnLogon` → `Job_OnLogon`). Paths left alone are the ones `check_leakage.ALLOW_PATHS` skips: `kibana.alert.rule*`, `*.threat*` and `kibana.alert.original_event`. The rule's threat block is identical for both classes and is where `NormalizedAlert.from_raw_alert` reads the technique ID, so the pipeline's `rule_id` (`T1053.005`) does not change; the parsed command line differs from the original only by the replaced token. Only raw Kibana alerts are touched: the flat legacy samples keep their `rule_id`, which is the pipeline's technique key.
* **Why `Job`.** The replacement is one fixed word, the same for every alert and both classes. A random-looking replacement was rejected: "the task name is random-looking or impersonates a system task" is a true-positive criterion in `PB-T1053.005`, so the replacement must neither create nor remove that signal.
* **Limitation.** The model sees a renamed task (`Job_OnLogon`), not the original lab name. The scrub is a pattern match on text: it removes tokens shaped like `T1xxx`, not other lab artifacts (`Atomic Red Team`, `art-`).
* **Not comparable.** Results computed before this commit are not comparable with results after it: the r03 prompts changed. The existing results under `evaluation/results/` predate it.
* **Known leaks left as they are.** `python scripts/check_leakage.py` over every ground-truth file reports 34 possible leaks in 32 alerts, all in the legacy `data/ground_truth.jsonl` (the dev file is clean): Atomic Red Team paths and values in `ATK-T1055.001`, `ATK-T1059.001` and `ATK-T1547.001`; the Nessus user agent in `BNG-T1046`; and `alert_id` (`BNG-T1xxx`) and `rule_id` (`T1xxx`) in the 8 flat benign samples, whose technique ID is in a top-level field while the raw Kibana attack alerts carry it only in the rule's threat block. The flat `alert_id` reaches the Stage 2 prompt (`Alert ID: BNG-T1xxx`), so LLM results on the legacy set, including the 2026-12 ablation re-run, may have been influenced; this is noted in `docs/evaluation_results.md`. The lab-collected dev data are raw Kibana alerts (UUID `alert_id`) and are not affected. They are out of scope here and were not changed.
* **Rule for future runs.** Before each Atomic run, check `Invoke-AtomicTest <id> -ShowDetails` for lab artifacts in names, paths and values (`ATOMIC`, `Atomic Red Team`, `art-`, `T1xxx`). Prefer `-InputArgs` with a neutral value, or a manual run with a neutral name. A manual run is recorded as `manual_lab_test`, not `atomic_red_team` (collection plan, principle 8).

---

### ADR-014: T1053.005 — Allowlist Row Added Before Run b02 (2026-12-09)

* **What changed.** One row was added to the PB-T1053.005 allowlist (Step 6): `InventoryAgent`, action `"C:\Program Files\InventoryAgent\invagent.exe"`, schedule `ONSTART`, created by `admin`. It was committed in `d9f3b4c` and pushed at **2026-12-09T15:53:16Z**; run b02 executed the command at **2026-12-09T15:54:35.319Z** (alert 15:54:57Z), 79 seconds later. The commit time on GitHub is the evidence that the authorization was recorded before the run, so b02 carries `label_confidence = high` and no `authorization_recorded_after_run` (contrast ADR-011, where the allowlist was amended after the runs).
* **Why b02 is a near-miss.** The playbook rates `/sc onstart` as High risk (it runs at every boot) and the task runs as `SYSTEM`, so the alert looks like persistence. It is benign because name, action and schedule all match one allowlist row. The creating `powershell.exe` ran at IntegrityLevel High, so the escalation criterion "created under `SYSTEM` context from a user-level process" does not apply.
* **r04.** The attack counterpart, `SyncHelper` (`/sc daily`, an action that runs `IEX` on a base64 value read from the registry; parent `cmd.exe /c C:\Users\Public\sync.cmd`), was run by hand and adapted from Atomic T1053.005 #7 with neutral names. It is recorded as `manual_lab_test` (collection plan, principle 8) and, like the other EQL-era runs, uses rule `b45f0907-…`. Event time 2026-12-09T15:42:37Z, alert 15:44:55Z.
* **Limitation: the installer branch is not evaluated.** b02 exercises only the allowlist branch of the false-positive criteria in PB-T1053.005 (name + action + schedule match one row). The other branch (a signed executable in `Program Files`, created by a recognized installer such as `msiexec.exe` or `setup.exe`, with a matching installation in the timeline and a task named after the product) is not tested by any lab-collected alert: b02's parent is `powershell.exe`, not an installer, and b04 (`LogRotate`) and b05 also match the allowlist. The only alert with a vendor parent is the hand-written `benign_T1053.005_updater_task.json` (parent `GoogleUpdate.exe`), which is a legacy sample and not part of the dev split. Results on this dataset therefore say nothing about how the model handles installer-created tasks, and a model that reads the allowlist correctly could still fail that branch. A future benign run needs a real installer parent to cover it.
* **Effect on ADR-012.** The sentence "the allowlist has not changed since" `a20666e` is now "unchanged until `d9f3b4c`", and the dev split grows from 8 to 10 alerts (5 attack, 5 benign). Both new alerts were collected with the EQL rule; the holdout rule constraint in ADR-012 is unchanged.

---

### ADR-015: Harness and Playbook Changes for the Thesis Revision Run (2026-12-10)

* **Why.** The simulated thesis review of 2026-12-04 asked for per-alert records (R6, R10), runs that are actual repetitions (R4), provenance (S9), correct LSASS criteria (R11, R12) and either a test of the benign-sample format confound or a statement that it is untested (R8).
* **Records.** Every run in a multi-run file now keeps its per-alert decisions (verdict, confidence, source, fallback reason), the file keeps commit, model digest, Ollama version and hardware, and `--seed-base N` gives run *i* the seed `N+i-1`. Without it all runs still use seed 42, so they only show reproducibility.
* **Leaks fixed at replay time.** ADR-013 left these in the legacy set: the hand-written benign samples put `Alert ID: BNG-T1xxx` into the Stage 2 prompt, used rule names that differ from the lab rules, and gave Suricata samples a host and user the raw alerts do not have. Their `alert_id` and `rule_uuid` are now hashed, their `rule_name` is the lab rule's name, and the Suricata samples lose host and user. Atomic Red Team names (`Atomic`, `atomics`, `ART`, `art-marker`) are replaced by `Job` in all alerts. Files on disk are unchanged.
* **Format test.** `--align-benign-fields` additionally removes from the hand-written Sysmon 3/10/13 samples the command line and parent process that the lab's raw alerts of those events do not carry, and maps `ingress`/`egress` to `to_server`. It is a partial test: other construction differences remain.
* **Playbook.** PB-T1003.001 criteria are rebuilt around the access-right bits: memory read by a non-allowlisted source is a true-positive indicator in any privilege context, and the "non-administrative context" and "read-only mask" clauses are gone. The criteria must fit the 1500 characters of the playbook section that reach the verdict prompt; the old section was 1721 characters, so earlier runs never saw the end of its "Escalate immediately" list. A test now guards the FP list of every playbook against this cut. Verifiability of all criteria: `docs/playbook-verifiability.md`.
* **Residual cues.** The Nessus user agent of `BNG-T1046`, the base64 marker text inside `ATK-T1059.001`, benign severities (hidden from the prompt, but read by the fallback heuristic) and the hand-written values themselves remain.
* **Not comparable.** Results from before this ADR, including `rerun_2026-12` (d41a5a8), were produced with the leaks and the old LSASS criteria. The new run differs in several ways at once (also the T1046 scanner allowlist, f3c82c3) and does not isolate the effect of any single change.

### ADR-016: B2 Rule-Based Triage Baseline (2026-12-13)

* **Why.** The thesis title promises an evaluation against a rule-based baseline. B1 is derived from author-assigned severities and H checks only the parent process (review S1, EIC W3). B2 is the planned stronger baseline (Phase 2 plan, step 3).
* **What.** Deterministic rules taken from each playbook's TP/FP criteria: a hard TP rule escalates; otherwise the alert closes only if every verifiable condition of the playbook's Close route holds; anything that cannot be verified escalates. Inputs are exactly those of C3 (sanitized alert + deterministic Stage 1), never severity, the LLM or the agentic tools. Full specification, rule IDs and operational definitions: `docs/baseline-b2.md`.
* **Decisions (accepted 2026-12-13).** D1: criteria tagged `no data`/`not queried`/`agentic` are dropped from Close routes (B2-strict, the literal reading, equals B0 where a route is blocked). D2: site inventories for PB-T1059.001, PB-T1071.001 and PB-T1547.001 before those techniques are collected. D3: App-V site fact for PB-T1055.001, or no benign T1055.001. D4: a full T1046 allowlist match overrides the sensitive-port item.
* **Implementation.** `agent/verdict/rule_baseline.py`; configuration `rule_baseline_b2` (mode `rule_b2`, optional, one run because it is deterministic). Stage 1 now also returns its results in structured form (`FactFindingOutput.structured_findings`); a test asserts that this field never changes the LLM prompt, so C3 inputs are unchanged.
* **D5 (settled by ADR-017).** The verdict prompt holds only the playbook's criteria section, so the LLM configurations never saw the PB-T1053.005 allowlist table. Option (a) was chosen: a Stage 1 check that both B2 and the LLM receive.
* **Integrity.** Written after the 18 dev labels existed and before any B2 run; dev scores of B2 are therefore not blind. The holdout score after the freeze is the evaluation. Any rule change after acceptance needs its own ADR; none after the holdout run.

### ADR-017: Stage 1 Task-Allowlist Check; No Lab Access From Tests (2026-12-13)

* **Found.** `VerdictAgent` puts only the playbook's "TP vs FP escalation criteria" section (first 1500 characters) into the prompt. PB-T1053.005's authorized-task table is in Step 6, outside that section, and Stage 1 had no check for it. The LLM configurations therefore saw "matches one allowlist row (Step 6)" without the rows, so they could not verify the Close criterion that the benign T1053.005 scenarios (b01–b05) were designed against. B2 would have read the table: an asymmetry in its favour (decision D5 of ADR-016).
* **Decision.** `integrations/task_allowlist.py` parses `/tn`, `/tr`, `/sc` (from `process.args`, else the command line), compares them with the Step 6 rows and reports each condition: task name allowlisted, action matches, schedule matches, all conditions met. Stage 1 adds one evidence line for every T1053.005 alert when enrichment is on, and the structured result for B2. No verdict words; the task name passes through the prompt guard. The table stays in the playbook (single source).
* **Rule for the D2 inventories.** Each new site table (PB-T1059.001, PB-T1071.001, PB-T1547.001, the T1055.001 site fact) gets a Stage 1 check of the same kind before its technique is collected, so the LLM and B2 see the same facts.
* **Not comparable.** C3/C4 evidence for T1053.005 alerts changes with this commit. Results computed before it (including the 2026-12-10 run on the 16-alert benchmark) are not comparable for those alerts.
* **No lab access from tests.** `evaluation/replay_harness.py` loaded `.env` on import, so tests that built a harness could reach the live cluster. `.env` is now loaded only in the harness `main()`. `tests/conftest.py` disables `.env` loading (`api/config.py` still loads it on import, for the server), removes the Elastic settings and refuses every non-loopback connection; `tests/test_no_lab_access.py` checks both.

### ADR-018: Reasoning, Evidence and Trace Kept per Alert and Run (2026-12-13)

* **Found.** The first dev run (`evaluation/results/dev_2026-12-13`, commit 0d3f08e: B2 once, C3 and C4 with seeds 100–104) stored only decision, confidence and source per alert. C3 and C4 closed the same five attacks (four T1046, `ATK-T1053.005-r07`) at confidence 0.90 in every run, but neither the model's reasoning nor the agent's findings were kept. The evidence Stage 1 gave for those alerts can be rebuilt offline: for each, it reported an allowlisted source or task name **and** a failed condition (outside the window; different action) with "all conditions met: no".
* **Decision.** Each per-alert record of every run now keeps `reasoning`, `risk_factors`, `evidence_extracted` (the Stage 1 lines the verdict stage received, pseudonymized as in the prompt) and `investigation_trace` (tool, arguments, status, result count; what the tools found is in the evidence lines). `scripts/analyze_ablation.py` prints them for every wrong decision.
* **Consequence.** The 2026-12-13 dev run is kept as it is; C3 and C4 are re-run on dev to read the reasoning. Files grow with the evidence and trace text (tens of kB per configuration on the dev set).

### ADR-019: Pseudonyms for Identities Found Only by Enrichment; Agent Tools Offered per Alert (2026-12-13)

* **Found (re-run `evaluation/results/dev_2026-12-13b`, commit 412ba82).**
  * *Identity leak.* Suricata alerts carry no host, so the identity map of a T1046 alert holds no host name. Stage 1 resolves the host from the source IP through `PseudonymizedElasticClient`, which only translated real values it already knew. For the alerts whose source is the victim (r02, r03, b03) the real name `desktop-thonlnr` therefore reached the agent's allowed values and the Stage 2 summary ("triggered on host '…'") in every configuration with enrichment (C1+E, C3, C4). b01, whose source is the ELK host, showed the pseudonym. Users and IPs in tool results had the same gap.
  * *Lab artifacts.* The ADR-015 scrub ran on the alert only. An agent tool result for `ATK-T1053.005-r07` contained `git.exe -C C:\AtomicRedTeam\atomics`.
  * *Invalid agent calls.* On all eight T1046 alerts the agent made no valid tool call: it was offered `get_parent_process` for an alert with no process, copied the empty `"entity_id": {}` from the allowed values and passed `host_name` as a one-item list, and stopped after two invalid actions.
* **Decision.**
  * The harness's Elastic proxy (`register_unknown`) gives every host, user or IP in a result that the identity does not hold the next pseudonym (`benchmark-host-2`, `benchmark-user-2`, the next free 10.255.0.x or 203.0.113.x), adds it to the identity so a later call that names it reaches the real value, and replaces values as whole words or whole addresses only (192.168.75.1 no longer matches inside 192.168.75.12). Built-in accounts, loopback, multicast and unspecified addresses are kept. Every result then passes through the harness's lab-artifact scrub. The allowlist and B2 proxies are unchanged.
  * The agent prompt lists only the tools whose inputs exist for the alert (no process tools without a process, no host tools without a host, no logons without a user) and only non-empty allowed values. A one-item list is read as its value; an empty value as the default; a list of several values is still invalid.
  * Tests: `tests/test_enrichment_pseudonyms.py`.
* **Not comparable.** C1+E, C3 and C4 inputs change for alerts whose enrichment returned an unknown identity or a lab artifact, and the C4 agent prompt changes for every alert. Results computed before this commit, including both 2026-12-13 dev runs, are not comparable with later ones. Both dev runs are kept as records; C3 and C4 are re-run on dev.

### ADR-020: Stage 2 Instruction: How the Playbook Criteria Combine (2026-12-13)

* **Found.** In the three dev runs (`dev_2026-12-13`, `-13b`, `-13c`; the last after ADR-019, with clean enrichment and an agent that found data for all 18 alerts) C3 and C4 closed the same five attacks at 0.90 in all five seeds: four T1046 scans outside the allowed window and `ATK-T1053.005-r07` (allowlisted name, different action). The reasoning names the failed condition and then closes anyway, e.g. "the scan is outside the allowed window … All playbook Step 4 conditions for a FALSE POSITIVE are met" and "the action does not match the allowlisted action. According to the playbook, if the task matches one allowlist row on name, action, and schedule, it should be treated as a FALSE POSITIVE". Both conditions are true-positive items in the playbooks ("outside … any documented maintenance window"; "on the allowlist (Step 6) but its action or schedule differs"). The agent also found evidence Stage 2 ignored (the r02 scan command lists ports 5601 and 9200, outside the scanner's allowed ports).
* **Decision.** A second triage instruction, `CRITERIA_RULE` in `agent/verdict/evaluator.py`, restates how the playbook lists combine: TRUE POSITIVE if any one TP item holds; FALSE POSITIVE only if all items of one FP route hold; a Stage 1 condition reported as "no" means the route it checks is not met, and an allowlisted source, host or task name is not enough on its own; if any TP item holds, ESCALATE. It names no technique, alert, port or window (a test checks this). It applies to every LLM configuration (C1–C4); the playbooks and Stage 1 are unchanged.
* **Ablation.** `full_pipeline_no_rule` (optional) runs C3 with the previous instructions, byte-identical to the prompt of `dev_2026-12-13c` (a test checks this), so the rule's effect can be measured on dev now and on holdout after the freeze. `criteria_rule` is a resume key.
* **Integrity.** The rule was written after reading the labels and the reasoning of the five dev misses, so dev results with it are tuned, not blind; they are reported as such. It is not changed again before the holdout run; the holdout score is the evaluation. Results for C1–C4 from before this commit used the old instructions.
* **Dev result (`evaluation/results/dev_2026-12-13d`, commit 584db19, seeds 100–104).**

  | | TP | FN | TN | FP | F1 | kappa |
  |---|---|---|---|---|---|---|
  | C3 without the rule (`dev_2026-12-13c`) | 4 | 5 | 9 | 0 | 0.615 | 0.444 |
  | C3 with the rule | 5 | 4 | 6 | 3 | 0.588 | 0.222 |
  | C4 without the rule (`dev_2026-12-13c`) | 4 | 5 | 9 | 0 | 0.615 | 0.444 |
  | C4 with the rule | 6–7 | 2–3 | 4 | 5 | 0.600–0.667 | 0.111–0.222 |

  * C3 now escalates `ATK-T1053.005-r07` but also three benign T1053.005 alerts (b02, b04, b05) for which Stage 1 reported "All Step 6 conditions met: yes". The reasoning cites generic TP items ("creating process is not a recognized software installer", "non-administrative user account") or contradicts the evidence ("random-looking name 'LogRotate'"; "action and schedule differ"). The four T1046 attacks are still closed ("the false-positive route is met, as all conditions are 'no'").
  * C4 escalates the r02 scans (and r03-3306 in three of five seeds), but for reasons the evidence contradicts ("source IP is not a recognized authorized scanner", "outside business hours", "1433 is a sensitive port"); neither the window condition nor the out-of-scope ports 5601/9200 the agent found are cited. Five of nine benign alerts are escalated. C4's decisions now differ between seeds (two decision vectors).
  * Part of the false alarms comes from the wording: "if any true-positive item holds, the decision is ESCALATE", read literally, conflicts with PB-T1053.005's allowlist route, which a reader (and B2, through its hard-TP list) gives precedence over the generic TP items. It is not reworded: that would be a second tuning round on the same 18 alerts.
* **Conclusion.** With llama3:8b the instruction shifts the balance between misses and false alarms; it does not make the model apply conjunctive or precedence logic. This is reported as a finding, with the reasoning above as evidence.
* **Configurations declared before the holdout run.** Primary: `full_pipeline_no_rule` (C3) and `full_pipeline_agentic_no_rule` (C4, added with this amendment), chosen on dev kappa. Ablation of the rule: `full_pipeline` and `full_pipeline_agentic`. Holdout runs B2 and all four. The code default (`criteria_rule=True`) is left unchanged so configuration names keep their meaning across result folders.
