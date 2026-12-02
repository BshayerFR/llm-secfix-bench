# Phase 3 results

Dataset: v8 (2017 cases). Each model answered every case once.

## The 4 result files

| File | Model | RAG | model_tag for judge_v3 |
|---|---|---|---|
| results_gemma4.jsonl | gemma4 | no | gemma4 |
| results_gptoss.jsonl | gpt-oss | no | gptoss |
| results_gemma4_rag.jsonl | gemma4 | yes | gemma4_rag |
| results_gptoss_rag.jsonl | gpt-oss | yes | gptoss_rag |

The judge results of each file are in judged_v3/<model_tag>/.

## What is RAG here
For each case we look up its rule in kb/kb_v8.json. If we find a fix text, we add one line to the prompt: "How to fix this rule: ...". If not, the normal prompt is used.
Script: evaluate_v3_rag.py (without RAG: evaluate_v3.py).

## Where the fix texts come from
Copied word for word from public sources, nothing written by us.
- Scanner documentation (Bandit, Semgrep, KICS, Kubescape, CodeQL, Hadolint, SonarQube, Checkov, Trivy).
- Kubernetes documentation and OWASP Cheat Sheets for rules that have no scanner documentation.
The source of each rule is in kb/kb_v8_sources.json and kb/kb_v8_references.json.

## Coverage
- 1446 of 2017 cases have a fix text.
- Bearer (237 cases) already has a fix section inside the case description.
- Conftest (144 cases) has no fix text, so it always uses the normal prompt.

## How a case passes
The target rule disappears, no new findings appear, and the fixed code keeps at least 50% of the original lines.

## Notes
- Settings: temperature 0.2, context 32768, two GPUs on Kaggle.
- The gpt-oss RAG run was finished in a second Kaggle session because of the 12-hour limit.
- One attempt per case, and a passing fix is not proven to be correct.
