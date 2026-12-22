# report-assembler Technical Design

Feature Name: report-assembler
Updated: 2026-12-22

## Description

新插件 `@dsh-external/dsh-report-assembler`：宿主平面 bundle，注册 `report_assemble` 模型工具。从 `dsh-redteam-results` 存读取 findings + 任务工作区 `evidence-index.md` + 锚定目标，渲染 Markdown 与 HTML 双格式报告到任务工作区 `reports/`。零新增运行时依赖（HTML 模板字符串生成）。

## Architecture

```mermaid
graph TD
    S["会话调用 report_assemble(workspace, modes?)"] --> R["readFindings：dsh-redteam-results store"]
    R --> V["分组排序：验证等级 → severity"]
    W["readEvidence：evidence-index.md + 文件存在性校验"] --> V
    V --> M["renderMarkdown"]
    V --> H["renderHtml（模板字符串，无依赖）"]
    M --> O["reports/report.md"]
    H --> O2["reports/report.html"]
    O --> E["登记 evidence-index"]
    O2 --> E
```

## Components and Interfaces

### 1. 插件骨架（复用合集既有布局）

```
plugins/dsh-report-assembler/
├── package.json          # engines.dsh 显式范围；peer dsh-tools
├── cordis.patch.yml      # 宿主平面工具行（inject ['tools']）
├── lib/index.js          # 工具注册 + 装配编排
├── lib/render.js         # 纯渲染函数（md/html），可独立单测
├── README.md
└── test/render.test.mjs
```

- `lib/index.js` 定义 `report_assemble`（`defineTool`），参数：`workspace`（必填）、`modes`（可选数组，缺省取该会话模式）、`format`（`both` 缺省 / `md` / `html`）。
- 数据源：`import { ... } from '@dsh-external/dsh-redteam-results/store'`（hunter 已验证该跨插件 import 路径）。
- `lib/render.js` 导出 `groupFindings(findings)`、`renderMarkdown({ meta, groups, broken })`、`renderHtml(...)`——纯函数，零 IO。

### 2. 部署面登记

- `deploy/deploy.mjs` PLUGINS 增加 `{ name: "dsh-report-assembler", hostPlane: true }`。
- `deploy/verify-deployment.mjs` DELIVERED 集合同步。
- 根 README 插件表增加一行；版本 v1.0.0。

## Data Models

```ts
interface Finding {            // 与 redteam-results 登记字段对齐
  id: string; title: string; severity: '严重'|'高'|'中'|'低';
  target: string; summary: string; type: string;
  poc: string; fix: string;
  status: '疑似'|'已触发未利用'|'完整利用链'|'影响证明';
  verifyNote?: string; mode: string; workspace: string; createdAt: number;
}
interface EvidenceCheck { findingId: string; pocFileExists: boolean; expScriptExists: boolean; impactRegistered: boolean }
interface ReportMeta { generatedAt: string; modes: string[]; targets: string[]; authorizationNote: string }
```

渲染顺序常量：等级序 `疑似 < 已触发未利用 < 完整利用链 < 影响证明`；severity 序 `严重 > 高 > 中 > 低`。

## Correctness Properties

1. 输出恒为双格式（或指定单格式），两格式 finding 集合与顺序一致。
2. 分组内排序为全序：等级 → severity → createdAt。
3. 证据缺失（poc 为空/文件不存在）的 finding 恒标注「证据缺失」且以疑似口径呈现，与其登记 status 无关地加警示（status 仍如实展示）。
4. 单条渲染异常被捕获并进 `broken` 清单，其余条目输出不受影响。
5. 渲染为纯函数：相同输入恒产相同输出（可快照对拍）。

## Error Handling

- store 打开失败 → 工具返回结构化错误（含指引：先经成果页登记 findings）。
- `reports/` 目录创建失败（权限）→ 工具报错并保留原始异常信息。
- finding 字段缺失 → 对应契约字段渲染为「缺失」，不抛错。

## Test Strategy

- `test/render.test.mjs`：分组排序、六字段缺失标注、证据缺失标注、损坏条目容错、md/html 输出一致性（同一 findings 夹具断言关键结构）。
- 集成面：部署后经 `deploy/verify-deployment.mjs` 走真实 loader 行加载；0.3/0.2 冒烟沿用宿主插桩确认行激活。

## References

[^1]: (plugins/dsh-hunter/lib/index.js) — 跨插件 import `@dsh-external/dsh-redteam-results/store` 的既有用法。
[^2]: (plugins/dsh-semgrep-audit/lib/index.js) — 双写产物与任务工作区落盘的既有范式。
[^3]: (src/manager.ts#L166) — mountPlane 判定：新插件缺省 host 平面（hostPlane 默认），无需改动。
