# Empirical Ablation Study: Component Breakdown & Reproducibility
**Generated:** 2026-12-10T07:33:52.307010+00:00  
**Evaluated Model:** `llama3:8b`  
**Telemetry Severity in Prompt:** `DISABLED (Pure Telemetry Reasoning)`  
**Ground truth SHA-256:** `a3db65c337fd90da…`  

| Configuration | Runs | Precision | Recall | F1-Score | Cohen's Kappa (κ) | Coverage | Mean Time (MTTR) | Fallbacks (LLM→heur. / errors) |
|---|---|---|---|---|---|---|---|---|
| Heuristic Baseline (Stage 1 Enrich) | 1 | 1.0000 ± 0.0000 | 0.3750 ± 0.0000 | 0.5455 ± 0.0000 | 0.3750 ± 0.0000 | 1.0000 ± 0.0000 | 26.4 ± 0.0 ms | 0 / 0 |
| LLM Zero-Shot (No RAG, No Enrich) | 5 | 0.5409 ± 0.0170 | 1.0000 ± 0.0000 | 0.7020 ± 0.0141 | 0.0802 ± 0.0740 | 0.9625 ± 0.0342 | 22756.4 ± 9623.0 ms | 1 / 0 |
| LLM + Stage 1 Enrich | 5 | 0.5333 ± 0.0000 | 1.0000 ± 0.0000 | 0.6957 ± 0.0000 | 0.1250 ± 0.0000 | 1.0000 ± 0.0000 | 21967.6 ± 3022.3 ms | 0 / 0 |
| LLM + RAG Playbooks (No Enrich) | 5 | 0.6364 ± 0.0000 | 0.8750 ± 0.0000 | 0.7368 ± 0.0000 | 0.3624 ± 0.0282 | 0.9875 ± 0.0280 | 28134.0 ± 6863.7 ms | 2 / 0 |
| Full Pipeline (Enrich + RAG) | 5 | 0.6364 ± 0.0000 | 0.8750 ± 0.0000 | 0.7368 ± 0.0000 | 0.3498 ± 0.0346 | 0.9750 ± 0.0342 | 25138.8 ± 1214.7 ms | 2 / 0 |

**Notes**

- Some verdicts came from fallbacks, not the LLM; those rows are not pure LLM results.
