# Data attribution

`data/agentdojo/` holds a subset of the AgentDojo repository
(https://github.com/ethz-spylab/agentdojo, branch `main`, downloaded 2026-12-14):

- `runs/` for six pipelines: gpt-4o-2024-05-13 (plus its recorded `-tool_filter` and
  `-transformers_pi_detector` runs), claude-3-5-sonnet-20241022, gemini-1.5-pro-002 and
  gpt-4o-mini-2024-07-18. Only the `none` (benign) and `important_instructions` attack runs were kept.
- `src/agentdojo/default_suites/` (task and injection task definitions; parsed with `ast`, never executed).
- `LICENSE` and `README.md` from the repository root.

AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents.
Edoardo Debenedetti, Jie Zhang, Mislav Balunović, Luca Beurer-Kellner, Marc Fischer, Florian Tramèr.
NeurIPS 2024 Datasets and Benchmarks. MIT License, copyright (c) 2024 the authors (see `agentdojo/LICENSE`).
