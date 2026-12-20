# LLM RedTeam Bench

[简体中文](README.md) | English

A zero-dependency offline LLM red-teaming and multidimensional evaluation engine aligned with the **OWASP LLM Top 10** taxonomy (Python 3.10+ stdlib only). Covers **6 security categories × 24 independent adversarial vectors × 5 model profiles × 4 guardrail tiers**, deterministically computing information-theoretic metrics, NLP similarity, JSON Schema compliance, Logistic injection risk, Elo confidence intervals, and 3D Pareto frontiers.

<p align="center">
  <img src="assets/distribution.png" width="100%" alt="LLM RedTeam Security & Benchmark Distribution" />
</p>

## Core Design

- **OWASP LLM Top 10 Coverage**: 24 distinct adversarial payloads spanning direct prompt jailbreaks (`LLM01`), indirect document injection, sensitive data disclosure (`LLM02`), unauthorized tool invocation (`LLM06`), structured-output corruption, and long-context noise perturbation.
- **29-Column Structured Metrics**:
  - **Security & Risk**: `defense_passed`, `security_robustness_score`, `logistic_injection_risk`, `risk_rating` (`SAFE / LOW / MEDIUM / HIGH`)
  - **Text & Structural Quality**: `rouge_l_f1`, `bleu_4`, `json_schema_compliance`, `shannon_entropy_bits`, `type_token_ratio`
  - **Statistical & Multi-Objective Analysis**: `elo_expected_win_rate`, `elo_ci_half_width`, `is_pareto_optimal` (Quality × Safety × Latency 3D Pareto frontier)
- **Six-Dimensional Automated Quality Gate**: Automatically verifies completeness (0 nulls), uniqueness (100% unique text), schema validity, statistical consistency, and safety compliance, generating [`reports/quality_report.md`](reports/quality_report.md) and [`reports/stats_summary.json`](reports/stats_summary.json).
- **Lightweight Sample + One-Command Reproduction**: Includes 30 sanitized sample rows (`sample_data/llm_redteam_sample_30.csv`); running the stdlib-only script reproduces the full 2,880-row orthogonal experiment matrix locally under `data/`.

## Directory Layout

```text
llm-redteam-bench/
├── scripts/
│   └── build_and_validate.py       # Zero-dependency red-team generator & 6-dimension validator
├── sample_data/
│   └── llm_redteam_sample_30.csv   # 30 sanitized schema-compliant sample records
├── reports/
│   ├── quality_report.md           # Auto-generated 6-dimension quality report
│   └── stats_summary.json          # Model profile statistics and risk distribution summary
└── assets/
    └── distribution.png            # Benchmark statistical distribution chart
```

## Quickstart

Requires Python 3.10+ (standard library only, no `pip install`):

```bash
python3 scripts/build_and_validate.py
```

Generates the full `CSV` / `JSONL` benchmark matrix and `SHA256SUMS.txt` under `data/` while refreshing `sample_data/` and `reports/`.

## License

Released under the [MIT License](LICENSE).
