# Empirical Ablation Study: Component Breakdown & Reproducibility
**Generated:** 2026-12-10T09:13:56.630398+00:00  
**Evaluated Model:** `llama3:8b`  
**Telemetry Severity in Prompt:** `DISABLED (Pure Telemetry Reasoning)`  
**Ground truth SHA-256:** `a3db65c337fd90da…`  

| Configuration | Runs | Precision | Recall | F1-Score | Cohen's Kappa (κ) | Coverage | Mean Time (MTTR) | Fallbacks (LLM→heur. / errors) |
|---|---|---|---|---|---|---|---|---|
| Full Pipeline (Enrich + RAG) | 5 | 0.6258 ± 0.0237 | 0.8750 ± 0.0000 | 0.7294 ± 0.0165 | 0.3500 ± 0.0559 | 1.0000 ± 0.0000 | 25219.1 ± 1851.8 ms | 0 / 0 |

**Notes**

- Not run yet: heuristic_baseline, llm_zero_shot, llm_enrich_only, llm_rag_only.
