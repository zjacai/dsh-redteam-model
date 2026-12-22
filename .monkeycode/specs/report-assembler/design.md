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

## 实现校准（2026-12-22，实施期对齐源码后的事实修订）

- **等级词汇**：store 实际词表为英文 `EVIDENCE_LEVELS`（unknown/partial/confirmed/impact），设计文中文四级按 `疑似/已触发未利用/完整利用链/影响证明` 展示映射（render.js EVIDENCE_LABELS/EVIDENCE_ORDER）；status 展示沿用 store 分模式词表并入一表（STATUS_LABELS）。
- **报告门一致性**（设计文未列，实施期补）：有 findings 的板先复用 dsh-sec-enforce `REPORT_GATE` + `gateLogHasPass` 查 gate-log——未过门的板不装配并在报告中注明修法；零发现板不查门（避免空板死锁）。redteam 板因 REPORT_GATE 刻意缺席而天然放行。
- **证据口径**：poc 为空 → 证据缺失；poc 含路径令牌但引用文件在工作区不存在 → 证据缺失；纯内联文本（无令牌）→ 不算缺失。令牌正则带边界组，绝对/越界引用一律无效（与 sec-enforce v1.5.0 pocRefs 同口径）。
- **复现脚本口径**：confirmed/impact 等级缺 `exp/<id>.py`（或 poc 引用的 exp/ 脚本）→ 「复现脚本缺失」徽标；partial 不要求 exp。
- **六字段契约**：漏洞名称/漏洞描述/等级/地址/测试过程/修复建议；描述=summary+description 合并；缺项显式标「缺失」；附注行带证据引用/影响证明/CVSS/验证注记。等级组标题即展示名（如「完整利用链（2 条）」）。
- **工具参数**：`scope`（session/all，缺省 session）+ `format`（both/md/html）+ `workspace`（缺省会话 cwd）+ `modes`（缺省当前会话模式）；all 走 `listFindingsAll` 跨会话聚合（总控汇总）。
- **产物登记**：写 `<workspace>/reports/report.md|html` 后在 evidence-index.md 追加「## 报告产物」节（缺节建节、幂等不重复建节），行格式 `- <iso> | report_assemble | <产物>（<范围>）`。
- **容错**：单条 finding 渲染异常 → 跳过并进报告末尾「损坏条目清单」（catch 内不回读 finding 防二次抛错）；整板异常兜底占位。
- **测试落位**：实现按插件既有约定放 `test/run.mjs`（自写 harness，39/39 通过），设计文所列 `test/render.test.mjs` 以该文件替代。
