# Empirical Ablation Study: Component Breakdown & Reproducibility
**Generated:** 2026-12-14T11:59:12.407101+00:00  
**Evaluated Model:** `llama3:8b`  
**Telemetry Severity in Prompt:** `DISABLED (Pure Telemetry Reasoning)`  
**Ground truth SHA-256:** `a3a07dc369844f34…`  

| Configuration | Runs | Precision | Recall | F1-Score | Cohen's Kappa (κ) | Coverage | Mean Time (MTTR) | Fallbacks (LLM→heur. / errors) |
|---|---|---|---|---|---|---|---|---|
| Full Pipeline (Enrich + RAG) | 5 | 0.6250 ± 0.0000 | 0.5556 ± 0.0000 | 0.5882 ± 0.0000 | 0.2222 ± 0.0000 | 1.0000 ± 0.0000 | 21758.7 ± 5909.9 ms | 0 / 0 |
| Full Pipeline + Agentic Stage 1 | 5 | 0.5682 ± 0.0207 | 0.7334 ± 0.0609 | 0.6400 ± 0.0365 | 0.1778 ± 0.0609 | 1.0000 ± 0.0000 | 85973.3 ± 7786.4 ms | 0 / 0 |

**Notes**

- Not run yet: heuristic_baseline, llm_zero_shot, llm_enrich_only, llm_rag_only.
- Full Pipeline + Agentic Stage 1: agentic Stage 1 found Elastic data for 100% of alerts.
