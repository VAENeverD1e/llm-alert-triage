# Excluded holdout files

Exported during holdout collection (2026-12-14 to 2026-12-16) and kept out of
`data/ground_truth_holdout.jsonl`. See `docs/holdout-scenarios.md`, Amendments.

* `attack_T1046_HA_N3_db_audit_oracle_2.json`: HA-N3 `_2`, same port 1521 as the kept file.
* `benign_T1046_HB_N3_db_audit_2.json`: HB-N3 `_2`, same port 5432 as the kept file.
* `benign_T1053.005_HB_S3_logoncleanup.json`: HB-S3 run from PowerShell by mistake; the
  cmd.exe run (`benign_T1053.005_HB_S3_logoncleanup_2.json`) is kept.

Rule: one alert per run and port (T1046), one per run (T1053.005); one decision is
counted once.
