# Requirements Document — project-engagement

Feature Name: project-engagement
Updated: 2026-12-22

## Introduction

现有 `dsh-redteam-results` 的成果归属严格按「会话 × 模式」隔离；真实演练/评估往往横跨多个会话与多个模式（例如先渗透拿点、再代码审计定位、最后应急溯源），需要以「项目（engagement）」为单位把多个会话的成果聚合起来，形成项目档案与统一台账。本特性在同一个插件内新增项目层，不新开插件。

## Glossary

- **项目（engagement）**：一次授权评估活动的档案，含名称、委托方、授权范围、目标清单、备注与状态。
- **挂接（attach）**：把某个会话归属到项目；一个会话最多属于一个项目，换项目即迁移。
- **项目聚合**：按项目下所有已挂接会话汇总 findings（跨会话、跨模式）。

## Requirements

### Requirement 1 项目档案管理

**User Story:** AS 红队队长, I want 建立与维护项目档案, so that 一次演练的授权信息与目标清单有固定载体。

#### Acceptance Criteria

1. WHEN 新建项目（无 id）且名称非空, the plugin SHALL 生成唯一 id 并写入档案，状态默认 `active`。
2. The 项目状态 SHALL 仅允许 `active`/`paused`/`closed`，非法值回落既有状态（新建时回落 `active`）。
3. WHEN 更新项目且只提供部分字段, the plugin SHALL 保留其余既有字段，并刷新 `updatedAt`。
4. IF 新建缺名称或更新不存在的 id, the plugin SHALL 抛出中文错误并拒绝写入。
5. WHEN 删除项目, the plugin SHALL 仅删除档案及挂接关系，会话与 findings 保持原样。

### Requirement 2 会话挂接与迁移

**User Story:** AS 模型/操作者, I want 把会话挂到项目, so that 多模式会话成果可归入同一演练。

#### Acceptance Criteria

1. WHEN 挂接已存在项目与合法会话 id, the plugin SHALL 记录挂接（含可选 mode/note 与 attachedAt）。
2. IF 会话已属于其它项目, the plugin SHALL 将其迁移到目标项目并在结果中回报 `movedFrom`。
3. WHEN 解绑会话, the plugin SHALL 在归属匹配（或未指定项目）时删除挂接；重复解绑幂等返回 `detached=false`。
4. IF 挂接的项目不存在, the plugin SHALL 抛出中文错误。
5. The 查询 SHALL 支持按会话取当前所属项目、按项目列出已挂接会话（含会话 meta）。

### Requirement 3 项目聚合查询与统计

**User Story:** AS 审计/汇报人员, I want 按项目汇总所有成果, so that 汇报口径不遗漏跨会话跨模式发现。

#### Acceptance Criteria

1. WHEN 按项目查询成果, the plugin SHALL 返回该项目下所有挂接会话的 findings（带 sessionId），不包含未挂接会话。
2. The 查询 SHALL 支持 mode/severity/status/q/from/to 过滤及分页（`all=true` 时可返回全量）。
3. The 项目统计 SHALL 含总数、严重度/状态分布、byMode 分模式计数与 sessionCount。
4. The 项目列表 SHALL 为每个项目附带 sessionCount 与 findingCount。

### Requirement 4 通道、工具与展示

**User Story:** AS Web 端用户与模型, I want 通过 UI/HTTP/工具操作项目档案, so that 两种入口行为一致。

#### Acceptance Criteria

1. The Web 通道 SHALL 提供 `projects.list/get/save/remove/attach/detach/bySession` 端点，`projects.get` 不存在时返回错误。
2. The 模型工具 `redteam_project` SHALL 支持建档/改档并自动挂入当前会话（取当前会话 id 与 mode），`detach=true` 时仅解绑；失败返回 `{ ok:false, error }`。
3. The 会话标签页 SHALL 提供「项目档案视图」：项目列表/新建/编辑/删除、挂入与解绑当前会话、项目统计、挂接会话清单、项目成果筛选与分页。
4. The 既有九模式成果页、任务台账视图、导出与存储行为 SHALL 保持向后兼容。
