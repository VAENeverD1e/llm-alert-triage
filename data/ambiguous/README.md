# Ambiguous scenarios

Exported alerts whose label cannot be justified by evidence committed **before** the run. They are not in any
ground-truth file and are not evaluated; `scripts/export_alerts.py` still reads this folder so an alert is never
exported twice. Move a file back to `data/benign_scenarios/` only after the evidence exists and is committed
(with its commit time earlier than the run's `started_utc`).

| File | Run | Why it is ambiguous |
|---|---|---|
| `benign_T1046_b01_nmap_inventory_scan*.json` | b01 (2026-12-08T15:34:49Z) | Source IP is allowlisted, but the allowlist window (`Daily 19:00–21:00`) and ports (`1-1024`) do not cover the run (alerts on 3306, 5432, 5800, 1433, 1521). |
| `benign_T1046_b03_nmap_db_audit*.json` | b03 (2026-12-08T15:50:23Z) | Authorization is change request CR-2026-1208, which is not in the repository, so it cannot be shown to predate the run. |

`label_confidence = low` for all of them. See `docs/decisions.md` ADR-010.
