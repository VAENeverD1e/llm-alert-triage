# Empirical Ablation Study: Component Breakdown & Reproducibility
**Generated:** 2026-12-17T03:04:46.837486+00:00  
**Evaluated Model:** `llama3:8b`  
**Telemetry Severity in Prompt:** `DISABLED (Pure Telemetry Reasoning)`  
**Ground truth SHA-256:** `312b1624456222df…`  

| Configuration | Runs | Precision | Recall | F1-Score | Cohen's Kappa (κ) | Coverage | Mean Time (MTTR) | Fallbacks (LLM→heur. / errors) |
|---|---|---|---|---|---|---|---|---|
| Full Pipeline (Enrich + RAG) | 5 | 0.6667 ± 0.0000 | 0.5333 ± 0.0000 | 0.5926 ± 0.0000 | 0.0833 ± 0.0000 | 1.0000 ± 0.0000 | 24703.9 ± 7000.0 ms | 0 / 0 |
| Full Pipeline + Agentic Stage 1 | 5 | 0.6800 ± 0.0298 | 0.6800 ± 0.0298 | 0.6800 ± 0.0298 | 0.1467 ± 0.0795 | 1.0000 ± 0.0000 | 95368.1 ± 12283.0 ms | 0 / 0 |
| B2 Rule Baseline (Stage 1 Enrich) | 1 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 71.1 ± 0.0 ms | 0 / 0 |
| Full Pipeline, prompt without criteria rule | 5 | 1.0000 ± 0.0000 | 0.4667 ± 0.0000 | 0.6364 ± 0.0000 | 0.3962 ± 0.0000 | 1.0000 ± 0.0000 | 20165.6 ± 4727.6 ms | 1 / 0 |
| Full Pipeline + Agentic Stage 1, prompt without criteria rule | 5 | 1.0000 ± 0.0000 | 0.5067 ± 0.0365 | 0.6720 ± 0.0325 | 0.4354 ± 0.0358 | 1.0000 ± 0.0000 | 99539.8 ± 6310.8 ms | 0 / 0 |

**Notes**

- Not run yet: heuristic_baseline, llm_zero_shot, llm_enrich_only, llm_rag_only.
- Some verdicts came from fallbacks, not the LLM; those rows are not pure LLM results.
- Full Pipeline + Agentic Stage 1: agentic Stage 1 found Elastic data for 86% of alerts.
- Full Pipeline + Agentic Stage 1, prompt without criteria rule: agentic Stage 1 found Elastic data for 86% of alerts.
