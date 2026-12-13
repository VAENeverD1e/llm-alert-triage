# Empirical Ablation Study: Component Breakdown & Reproducibility
**Generated:** 2026-12-13T11:56:33.573021+00:00  
**Evaluated Model:** `llama3:8b`  
**Telemetry Severity in Prompt:** `DISABLED (Pure Telemetry Reasoning)`  
**Ground truth SHA-256:** `a3a07dc369844f34…`  

| Configuration | Runs | Precision | Recall | F1-Score | Cohen's Kappa (κ) | Coverage | Mean Time (MTTR) | Fallbacks (LLM→heur. / errors) |
|---|---|---|---|---|---|---|---|---|
| Full Pipeline (Enrich + RAG) | 5 | 1.0000 ± 0.0000 | 0.4444 ± 0.0000 | 0.6154 ± 0.0000 | 0.4444 ± 0.0000 | 1.0000 ± 0.0000 | 19399.5 ± 4526.8 ms | 0 / 0 |
| Full Pipeline + Agentic Stage 1 | 5 | 1.0000 ± 0.0000 | 0.4444 ± 0.0000 | 0.6154 ± 0.0000 | 0.4444 ± 0.0000 | 1.0000 ± 0.0000 | 85193.1 ± 6094.2 ms | 0 / 0 |

**Notes**

- Not run yet: heuristic_baseline, llm_zero_shot, llm_enrich_only, llm_rag_only.
- Full Pipeline + Agentic Stage 1: agentic Stage 1 found Elastic data for 100% of alerts.
