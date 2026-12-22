# Design Document — sarif-output

Feature Name: sarif-output
Updated: 2026-12-22
Plugin: `plugins/dsh-semgrep-audit`（version 1.0.1 → 1.1.0）

## Overview

在 `lib/index.js` 新增纯函数 `buildSarif(raw, meta)`，从 semgrep `--json` 输出构造 SARIF 2.1.0；`runSemgrep` 在写 JSON 后同步写 `artifacts/scans/semgrep-<ts>.sarif`，并把两路径一起登记到 evidence-index。不改命令参数（不启用 semgrep 自带 `--sarif`，避免双跑/双输出格式不一致），单源 JSON 保证对账与 SARIF 口径一致。

## Data Model

SARIF 2.1.0（最小完备集）：

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "semgrep", "informationUri": "https://semgrep.dev", "rules": [{ "id", "shortDescription": { "text" }, "properties": { "severity" } }] } },
    "results": [{ "ruleId", "level", "message": { "text" }, "locations": [{ "physicalLocation": { "artifactLocation": { "uri" }, "region": { "startLine" } } }] }],
    "properties": { "layer", "target", "generatedAt" }
  }]
}
```

- 去重键 `rule|file|line`（与 `parseSemgrepJson` 的 unique 同口径）。
- level 映射：ERROR→error、WARNING→warning、INFO→note、其它→warning。
- rules 按 ruleId 首次出现登记，shortDescription 取首条 message（≤200 字符）。
- message 截断 500 字符；uri 正斜杠化；startLine ≤0 取 1。
- 全量输出不设 cap（对账展示 cap 仅用于摘要/hits）。

## API Changes

- 新增导出 `buildSarif(raw, meta)` → `{ ok, sarif, results }` 或 `{ ok: false, error }`。
- `runSemgrep` 返回值新增 `sarifFile`（相对工作区路径）。
- evidence-index 证据列：`artifacts/scans/semgrep-<ts>.json；artifacts/scans/semgrep-<ts>.sarif`。

## Compatibility

JSON 落盘、对账 md/csv、证据编号与错误分支不变；新增文件为增量产物。旧测试断言仅查证据行含 `semgrep scan --json`，不受影响。

## Testing

`test/run.mjs` 增加：buildSarif 结构/映射/去重/路径正斜杠/startLine 兜底/非 JSON 拒绝；runSemgrep 注入 spawn 断言 sarif 落盘且可解析、`sarifFile` 字段、证据行含 sarif。
