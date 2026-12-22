# sarif-output Task List

Updated: 2026-12-22

## Tasks

- [x] T1 lib/index.js：`buildSarif(raw, meta)` 纯函数（SARIF 2.1.0；对账同口径去重；level 映射；rules 去重；全量结果）
- [x] T2 lib/index.js：`runSemgrep` 落 `artifacts/scans/semgrep-<ts>.sarif`、返回 `sarifFile`、证据行同时列 JSON+SARIF
- [x] T3 test/run.mjs：buildSarif 用例 + runSemgrep SARIF 落盘用例
- [x] T4 文档与版本：README、package.json 1.1.0
- [x] T5 验证：`node test/run.mjs` + 根 `npm run check`
