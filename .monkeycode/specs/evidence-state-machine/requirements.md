# Requirements Document — evidence-state-machine

Feature Name: evidence-state-machine
Updated: 2026-12-22

## Introduction

`dsh-sec-enforce` 确定性工具拦截强化：finding 验证等级升级从「模型自觉」升级为「运行时硬校验」。`redteam_finding_update` 的状态升级动作必须携带已落盘的证据工件，缺失即拒绝并给出结构化原因；降级与普通字段编辑照常放行。每次拒绝进入 sec-enforce 既有审计台账。

## Glossary

- **验证等级**：`疑似` → `已触发未利用` → `完整利用链` → `影响证明`，单调递增序列。
- **证据工件**：任务工作区内真实存在的文件——poc 请求包/复现脚本、evidence-index 登记项。
- **升级动作**：`redteam_finding_update` 将 finding 状态变更为更高验证等级。

## Requirements

### Requirement 1 升级证据门

**User Story:** AS 安全研究员, I want 报告里每条已验证结论都有可回溯证据, so that 交付结论可信。

#### Acceptance Criteria

1. WHEN `redteam_finding_update` 请求把 finding 从 `疑似` 升级到 `已触发未利用`, sec-enforce SHALL 校验以下至少一项存在：poc 字段引用的文件位于任务工作区且真实存在、或 evidence-index 中存在关联登记项。
2. WHEN 请求升级到 `完整利用链`, sec-enforce SHALL 在上述校验之外要求 exp 复现脚本文件存在（约定路径 `exp/<finding-id>.py` 或 finding 登记的 exp 路径）。
3. WHEN 请求升级到 `影响证明`, sec-enforce SHALL 要求 evidence-index 中存在影响证明类登记项。
4. IF 对应证据工件缺失, sec-enforce SHALL 拒绝该次状态变更、保持 finding 原状态，并返回结构化原因：缺失工件类型、约定路径、登记指引。

### Requirement 2 放行面

**User Story:** AS 会话, I want 非升级操作保持流畅, so that 门禁不影响日常工作。

#### Acceptance Criteria

1. WHEN 状态变更方向为降级（验证等级降低）或状态值未知, the gate SHALL 放行并交给下游正常处理。
2. WHEN `redteam_finding_update` 只编辑非状态字段（title/fix/verifyNote 等）, the gate SHALL 放行。
3. WHEN 被调用的工具非 `redteam_finding_update`, the gate SHALL 直接放行（零开销路径）。

### Requirement 3 审计

**User Story:** AS 安全研究员, I want 每次拒绝都有台账, so that 可以复盘门禁行为。

#### Acceptance Criteria

1. The gate SHALL 把每次拒绝写入 sec-enforce 既有拦截审计（工具名、finding 标识、缺失工件类型、时间）。
2. The gate SHALL 复用 sec-enforce 现有的审计存储与查询路径，零新增依赖。
