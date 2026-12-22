# evidence-state-machine Technical Design

Feature Name: evidence-state-machine
Updated: 2026-12-22

## Description

在 `dsh-sec-enforce` 既有确定性拦截层内新增「证据门」：拦截 `redteam_finding_update` 的验证等级升级动作，按目标等级校验证据工件存在性，缺失即拒绝并写入拦截审计。sec-enforce 拒绝动作属于模型可修复错误，会话收到结构化原因后可先落证据再重试。

## Architecture

```mermaid
graph TD
    A["redteam_finding_update 工具调用"] --> B{"gate: redteam-state-evidence"}
    B -->|"非该工具"| P["放行"]
    B -->|"非升级方向"| P
    B -->|"仅非状态字段"| P
    B -->|"升级到 已触发未利用"| C1{"poc 文件在 workspace 或 evidence-index 有关联项?"}
    B -->|"升级到 完整利用链"| C2{"C1 且 exp 脚本存在?"}
    B -->|"升级到 影响证明"| C3{"evidence-index 有影响证明登记项?"}
    C1 -->|"缺失"| X["拒绝 + 结构化原因 + 拦截审计"]
    C2 -->|"缺失"| X
    C3 -->|"缺失"| X
    C1 -->|"通过"| P
    C2 -->|"通过"| P
    C3 -->|"通过"| P
```

## Components and Interfaces

### 1. sec-enforce 内新增门（不新建插件）

- 位置：`plugins/dsh-sec-enforce/lib/index.js` 既有 gates 数组追加 `redteamStateEvidenceGate`，复用现有 `checkToolCall(args)` 返回 `{ allowed, reason }` 协议。
- 等级比较：常量序 `['疑似','已触发未利用','完整利用链','影响证明']`，`newIdx > oldIdx` 即升级；未知状态值按放行处理（交给下游）。
- 工件校验函数（导出供测试）：
  - `resolveWorkspace(args)` — 取 finding 登记的 workspace；
  - `checkPoc(args)` — poc 字段为文件路径（`poc/…`、`evidence/…` 等）时 `fs.existsSync(workspace + path)` 为真即通过；poc 为内联文本（非路径形态）视为无文件证据；
  - `checkEvidenceIndex(workspace, findingId)` — 解析 `evidence-index.md` 中含该 finding id 的行；
  - `checkExp(args)` — `exp/<id>.py` 或登记 exp 路径存在；
  - `checkImpact(workspace)` — evidence-index 存在影响证明类条目。
- 拒绝原因结构化输出：缺失工件类型 + 约定路径（如 `exp/<finding-id>.py`）+ 先登记 evidence-index 的指引；随后走 sec-enforce 既有审计写入路径。

### 2. 路径约定（与各模式 playbook 既有纪律对齐）

- poc/exp 文件引用均相对任务工作区根；sec-enforce 仅校验「文件存在」，内容质量仍由研究纪律与模式 checklist 承担（分层不越权）。

## Data Models

```ts
interface GateDecision {
  allowed: boolean
  reason?: {
    code: 'EVIDENCE_MISSING_POC_FILE' | 'EVIDENCE_MISSING_EXP' | 'EVIDENCE_MISSING_IMPACT'
    missingArtifacts: string[]   // 例：['exp/rb-7.py', 'evidence-index 条目 rb-7']
    guidance: string
  }
}
```

## Correctness Properties

1. 升级请求缺证据恒被拒，且 finding 状态保持原值（拒绝发生在写入前，sec-enforce 拦截即不触达 redteam-results 写路径）。
2. 降级、未知状态、非状态字段编辑、非目标工具调用恒放行。
3. 每次拒绝产生恰一条审计记录，审计 schema 与 sec-enforce 现有台账一致。
4. 门函数为纯校验（读文件系统、无写入），重复调用幂等。

## Error Handling

- workspace 不存在 / 不可读 → 按「证据缺失」拒绝（安全侧默认），原因中注明 workspace 校验失败。
- evidence-index.md 不存在 → 视为无登记项（同缺失路径）。
- poc 路径为绝对路径或越出 workspace → 判为无效证据，走缺失分支。

## Test Strategy

- `plugins/dsh-sec-enforce/test/evidence-gate.test.mjs`（node:test + 临时工作区夹具）：
  1. 升级到各等级、缺对应工件 → 拒绝且 reason.code 正确；
  2. 备齐工件后重试 → 放行；
  3. 降级 / 同级 / 未知状态 / 仅改 fix 字段 → 放行；
  4. 非目标工具名 → 放行且零文件读取（计数桩）；
  5. 绝对路径 / 越界路径 → 拒绝。

## References

[^1]: (plugins/dsh-sec-enforce/lib/index.js) — 既有 gates 协议与拦截审计写入路径，本设计复用其结构。
[^2]: (plugins/dsh-sec-enforce/README.md) — 「拒绝即可修复错误」的定位说明，证据门沿用该交互契约。

## 实现校准（2026-12-22，实施期对齐源码后的事实修订）

- **等级词汇**：store 实际词表是英文 `EVIDENCE_LEVELS = ["unknown","partial","confirmed","impact"]`（dsh-redteam-results/lib/store.js:34），设计文的中文四级按 `unknown=疑似 / partial=已触发未利用 / confirmed=完整利用链 / impact=影响证明` 映射（EVIDENCE_RANK 序同设计序）；拒绝文案用中文展示名，校验一律走英文词表。
- **拦截点**：sec-enforce 实际无 `gates` 数组/checkToolCall 协议，走 buildGuard 的 `exec.name` 分支（与 reportGate/dangerousOps 同形态）；新增 `redteam_finding_update` 分支 + `evidenceGate` 配置（默认 true）。
- **门控范围**：只拦 evidenceLevel **升级**（rank 上升）；status→verified 继续走既有验证纪律与 store 规则，不在此门（与设计「仅状态字段放行」一致并显式化）。
- **现行 finding 来源**：`getFinding(store, sessionId, id)`（agent.session.id 解析），store 懒加载，DB 路径 `~/.dsh/redteam-results/results.db` 与 dsh-redteam-results/本插件三处同步。
- **工件校验**（scanFindingUpdate 纯函数，导出供测试）：
  - partial：poc 非空 **且**（poc 引用文件在工作区存在 / evidence-index.md 含本条 id / 证据引用字段非空）——设计文「poc 为内联文本视为无文件证据」细化为：内联文本本身满足 poc 非空，锚点三者其一即可；
  - confirmed：另需 `exp/<id>.py` 或 poc 引用的 `exp/` 脚本落盘；
  - impact：另需 impact 字段非空 **或** evidence-index.md 含「本条 id + 影响/impact」行（checkImpact 落地为 evidenceIndexImpact 行级判定，采纳 impact 字段作为等价锚点）。
- **路径口径**：与 dsh-report-assembler 同款令牌正则（带边界组，防 `/etc/x.sh` 被截成 `etc/x.sh`）；绝对/越界引用一律无效（safeWorkspaceRef）。
- **兼容性**：readFinding/readEvidenceIndex 为 buildGuard 注入项，缺省 no-op 放行（既有测试与降级场景不受影响）。
- **测试落位**：实现按插件既有约定放 `plugins/dsh-sec-enforce/test/run.mjs`（自写 harness 第 18 节），设计文所列 `test/evidence-gate.test.mjs` 以该节替代（147/147 通过）。
