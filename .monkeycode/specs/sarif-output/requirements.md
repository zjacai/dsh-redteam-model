# Requirements Document — sarif-output

Feature Name: sarif-output
Updated: 2026-12-22

## Introduction

`dsh-semgrep-audit` 的扫描产物目前只有 semgrep 原始 JSON + 对账 md/csv。下游平台（CI 代码扫描、缺陷管理、看板）消费的标准交换格式是 SARIF 2.1.0。本特性在每次扫描时同步落一份 SARIF 日志，口径与对账一致（按 rule|file|line 去重、全量输出），供平台直接导入。

## Glossary

- **SARIF**：Static Analysis Results Interchange Format，OASIS 标准静态分析结果交换格式（本节实现 2.1.0）。
- **命中**：semgrep 一条 result（check_id + path + start.line + severity + message）。
- **对账口径**：按 `rule|file|line` 去重后的命中集合。

## Requirements

### Requirement 1 SARIF 生成

**User Story:** AS 扫描平台, I want 每次 semgrep 扫描都产出一份标准 SARIF 日志, so that 结果可直接导入平台。

#### Acceptance Criteria

1. WHEN semgrep 输出可解析 JSON, the plugin SHALL 生成 SARIF 2.1.0 日志并写入 `artifacts/scans/semgrep-<ts>.sarif`（与 JSON 同时间戳）。
2. The SARIF log SHALL 含 `runs[0].tool.driver`（name=semgrep、informationUri、去重后的 rules 数组）与 `runs[0].results`（ruleId、level、message、locations）。
3. The SARIF results SHALL 与对账同口径去重（`rule|file|line`），不截断展示上限。
4. The severity→level 映射 SHALL 为 ERROR→error、WARNING→warning、INFO→note，其余→warning。
5. 每个 location SHALL 含 `artifactLocation.uri`（正斜杠路径）与 `region.startLine`（≤0 时取 1）。
6. The SARIF log SHALL 在 `runs[0].properties` 附 layer、target、generatedAt 元信息。

### Requirement 2 工具返回与证据索引

**User Story:** AS 会话, I want 扫描结果里能看到 SARIF 产物路径, so that 可交接给下游。

#### Acceptance Criteria

1. WHEN semgrep 输出非 JSON, the plugin SHALL 不生成 SARIF 并沿用既有错误返回。
2. The `semgrep_scan` 返回 SHALL 含 `sarifFile`（相对工作区路径）。
3. The `evidence-index.md` 证据行的证据列 SHALL 同时列出 JSON 与 SARIF 相对路径。

### Requirement 3 向后兼容

**User Story:** AS 既有调用方, I want 原 JSON/对账/证据行为不变。

#### Acceptance Criteria

1. The plugin SHALL 保持现有 JSON 落盘、对账双写与证据编号自增行为不变。
