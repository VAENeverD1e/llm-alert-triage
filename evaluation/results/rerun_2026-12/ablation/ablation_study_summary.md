# Empirical Ablation Study: Component Breakdown & Reproducibility
**Generated:** 2026-12-04T01:48:07.243613+00:00  
**Evaluated Model:** `llama3:8b`  
**Telemetry Severity in Prompt:** `DISABLED (Pure Telemetry Reasoning)`  
**Ground truth SHA-256:** `a3db65c337fd90da…`  

| Configuration | Runs | Precision | Recall | F1-Score | Cohen's Kappa (κ) | Coverage | Mean Time (MTTR) | Fallbacks (LLM→heur. / errors) |
|---|---|---|---|---|---|---|---|---|
| Heuristic Baseline (Stage 1 Enrich) | 1 | 1.0000 ± 0.0000 | 0.3750 ± 0.0000 | 0.5455 ± 0.0000 | 0.3750 ± 0.0000 | 1.0000 ± 0.0000 | 650.9 ± 0.0 ms | 0 / 0 |
| LLM Zero-Shot (No RAG, No Enrich) | 5 | 0.5990 ± 0.0367 | 1.0000 ± 0.0000 | 0.7487 ± 0.0296 | 0.2643 ± 0.0779 | 0.9500 ± 0.0280 | 27778.0 ± 1287.1 ms | 4 / 0 |
| LLM + Stage 1 Enrich | 5 | 0.5714 ± 0.0000 | 1.0000 ± 0.0000 | 0.7273 ± 0.0000 | 0.2500 ± 0.0000 | 1.0000 ± 0.0000 | 18346.4 ± 1941.6 ms | 0 / 0 |
| LLM + RAG Playbooks (No Enrich) | 5 | 0.6364 ± 0.0000 | 0.8750 ± 0.0000 | 0.7368 ± 0.0000 | 0.2940 ± 0.0401 | 0.9250 ± 0.0280 | 26217.4 ± 6687.7 ms | 11 / 0 |
| Full Pipeline (Enrich + RAG) | 5 | 0.7000 ± 0.0000 | 0.8750 ± 0.0000 | 0.7778 ± 0.0000 | 0.5000 ± 0.0000 | 1.0000 ± 0.0000 | 29369.1 ± 2843.7 ms | 0 / 0 |

**Notes**

- Some verdicts came from fallbacks, not the LLM; those rows are not pure LLM results.
