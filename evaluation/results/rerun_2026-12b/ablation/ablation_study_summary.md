# Empirical Ablation Study: Component Breakdown & Reproducibility
**Generated:** 2026-12-10T04:57:59.171703+00:00  
**Evaluated Model:** `llama3:8b`  
**Telemetry Severity in Prompt:** `DISABLED (Pure Telemetry Reasoning)`  
**Ground truth SHA-256:** `a3db65c337fd90da…`  

| Configuration | Runs | Precision | Recall | F1-Score | Cohen's Kappa (κ) | Coverage | Mean Time (MTTR) | Fallbacks (LLM→heur. / errors) |
|---|---|---|---|---|---|---|---|---|
| Heuristic Baseline (Stage 1 Enrich) | 1 | 1.0000 ± 0.0000 | 0.3750 ± 0.0000 | 0.5455 ± 0.0000 | 0.3750 ± 0.0000 | 1.0000 ± 0.0000 | 26.4 ± 0.0 ms | 0 / 0 |
| LLM + RAG Playbooks (No Enrich) | 5 | 0.6364 ± 0.0000 | 0.8750 ± 0.0000 | 0.7368 ± 0.0000 | 0.3624 ± 0.0282 | 0.9875 ± 0.0280 | 28134.0 ± 6863.7 ms | 2 / 0 |
| Full Pipeline (Enrich + RAG) | 5 | 0.6364 ± 0.0000 | 0.8750 ± 0.0000 | 0.7368 ± 0.0000 | 0.3498 ± 0.0346 | 0.9750 ± 0.0342 | 25138.8 ± 1214.7 ms | 2 / 0 |

**Notes**

- Not run yet: llm_zero_shot, llm_enrich_only.
- Some verdicts came from fallbacks, not the LLM; those rows are not pure LLM results.
