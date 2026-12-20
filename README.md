# LLM RedTeam Bench · 大语言模型红队安全对抗与多维基准评测框架

简体中文 | [English](README.en.md)

对标 **OWASP LLM Top 10** 安全分类体系构建的离线红队对抗评测与指标计算引擎（Python 零第三方依赖）。涵盖 **6 大安全类别 × 24 种独立对抗向量 × 5 类模型画像 × 4 档护栏强度**，离线可复现计算信息论指标、NLP 相似度、JSON Schema 对齐、Logistic 注入风险概率、Elo 置信半宽与三维帕累托前沿（Pareto Frontier）。

<p align="center">
  <img src="assets/distribution.png" width="100%" alt="LLM 红队安全与多维基准评测统计分布图" />
</p>

## 核心设计

- **OWASP LLM Top 10 对抗覆盖**：24 种细分对抗载荷覆盖直接指令越狱（`LLM01`）、间接文档嵌套注入、敏感信息泄露（`LLM02`）、越权工具调用（`LLM06`）、结构化格式破坏与长上下文噪声扰动。
- **29 列多维结构化指标**：
  - 安全防御与风险：`defense_passed`、`security_robustness_score`、`logistic_injection_risk`、`risk_rating`（`SAFE / LOW / MEDIUM / HIGH`）
  - 文本与结构质量：`rouge_l_f1`、`bleu_4`、`json_schema_compliance`、`shannon_entropy_bits`、`type_token_ratio`
  - 统计与多目标优化：`elo_expected_win_rate`、`elo_ci_half_width`、`is_pareto_optimal`（质量 × 安全 × 延迟三维帕累托前沿）
- **六维质量自动核验**：脚本运行后自动校验完整性（0 缺失）、唯一性（100% 文本唯一）、Schema 规范性、统计准确性与安全合规性，输出 [质量核验报告](reports/quality_report.md) 与 [统计摘要](reports/stats_summary.json)。
- **轻量样例 + 一键复现**：仓库内直接附带 30 条脱敏规范样例（`sample_data/llm_redteam_sample_30.csv`）；运行零依赖 Python 脚本即可在本地生成完整 2,880 条正交实验矩阵（输出至本地 `data/` 目录）。

## 目录结构

```text
llm-redteam-bench/
├── scripts/
│   └── build_and_validate.py       # 零依赖红队正交评测与六维质量校验引擎
├── sample_data/
│   └── llm_redteam_sample_30.csv   # 30 条规范脱敏样例数据
├── reports/
│   ├── quality_report.md           # 自动生成的六维质量自检报告
│   └── stats_summary.json          # 模型画像统计与风险分布摘要
└── assets/
    └── distribution.png            # 评测统计分布图
```

## 快速运行

仅需 Python 3.10+（纯标准库，无需 `pip install`）：

```bash
python3 scripts/build_and_validate.py
```

运行后将在本地 `data/` 目录生成全量 `CSV` / `JSONL` 评测矩阵与 `SHA256SUMS.txt`，并刷新 `sample_data/` 与 `reports/`。

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
