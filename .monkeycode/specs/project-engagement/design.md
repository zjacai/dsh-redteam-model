# Design — project-engagement

Updated: 2026-12-22

## 数据模型（`lib/store.js`）

- `projects`：`id TEXT PRIMARY KEY`（`pj-<ts36>-<rand>`）、`name`、`client`、`scope`、`targets`、`notes`、`status`（`active|paused|closed`）、`created_at`、`updated_at`。
- `project_sessions`：`session_id TEXT PRIMARY KEY`（强制一会话最多一项目）、`project_id TEXT NOT NULL`、`mode`、`note`、`attached_at`；索引 `idx_project_sessions_project`。
- 建表走 `SCHEMA` 幂等 `CREATE TABLE IF NOT EXISTS`，不触碰既有 `findings`/`meta` 表与行。
- 清字段复用 `cleanText/cleanEnum`；时间用 `nowIso()`。

## Store API

- `PROJECT_STATUSES` 常量导出。
- `listProjects(store)`：`projects` 左连带子查询 `session_count`/`finding_count`，按 `updated_at DESC, created_at DESC` 排序。
- `getProject(store,id)` / `saveProject(store,{id,name,client,scope,targets,notes,status})` → `{project, created}`（更新为 partial：未传字段保留旧值；状态非法回落旧值）。
- `removeProject(store,id)`：删 `projects` 行 + `project_sessions` 行，findings 不动。
- `attachSession(store, projectId, sessionId, {mode,note})` → `{ok, projectId, sessionId, movedFrom}`；UPSERT `session_id` 主键实现迁移。
- `detachSession(store, sessionId, projectId?)` → `{detached, projectId?}`。
- `getProjectBySession(store, sessionId)`；`listProjectSessions(store, projectId)`（附 `meta:getMeta`）。
- `listProjectFindings(store, projectId, filters)`：SQL JOIN `findings f JOIN project_sessions ps ON ps.session_id=f.session_id`，复用既有过滤/分页语义（`DEFAULT_PAGE_SIZE`、pageSize 1–100、`all` 返回全量）。
- `projectOverview(store, projectId)` → `{...statsOf(findings,""), byMode, sessionCount}`。

## 分发与工具（`lib/index.js`）

- `dispatch` 新端点：`projects.list`、`projects.get`（返回 `{project,sessions,list,stats}`）、`projects.save`、`projects.remove`、`projects.attach`、`projects.detach`、`projects.bySession`。
- `ctx.tools.register(redteam_project)`：参数 `project_id/name/client/scope/targets/notes/status/detach`；`sessionOf(ctx, exec)` 取当前会话；`detach=true` 仅 `detachSession`，否则 `saveProject` + `attachSession(mode=session.mode)`；`try/catch` 包中文错误。

## 客户端（`lib/client.js`）

- 侧栏新增「项目档案视图」（key `__projects__`），`ProjectsView` 组件（`React.createElement`，不用 JSX）。
- 挂载时 `projects.list` + `projects.bySession` 自动定位当前会话所属项目；选中项目后 `projects.get` 加载详情（含筛选/分页）。
- 表单字段与 store 一致；删除前 `window.confirm` 提示“仅解除挂接，成果保留”。

## 测试（`test/run.mjs`）

- 覆盖：建档默认值/校验、部分更新、挂接迁移与 movedFrom、解绑幂等、删除级联语义、跨会话跨模式聚合与过滤分页、统计与列表计数、`projects.*` 端点全链。

## 兼容性

- 既有 `findings` 表、九模式视图、导出与工具签名不变；版本升至 1.1.0；engines/peer 范围不变。
