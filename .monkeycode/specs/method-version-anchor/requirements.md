# Requirements Document — method-version-anchor

Feature Name: method-version-anchor
Updated: 2026-12-22

## Introduction

自定义工作方法论（AttackAtlas methods）目前只存图数据，没有版本与体系锚点：模板保存后无法知道写于哪一版图谱体系，体系演进（主类/子项增删改名）后运行信封只能逐步降级，用户看不出「此模板引用了旧体系」。本特性为方法论引入两项锚定：模板修订号 `rev` 与图谱体系版本指纹 `taxVersion`，并在读取与运行时做漂移检测，显式提示版本漂移与失配引用，同时保持既有模板可读可运行。

## Glossary

- **图谱体系版本（taxVersion）**：内置 taxonomy 结构骨架（阶段 id 序列、形态 id 序列、主类 id 与子项 id 序列）的确定性指纹（sha256 前 12 位十六进制）。
- **修订号（rev）**：单条方法论每次保存自增的整数（新建为 1）。
- **漂移（drift）**：保存时的 taxVersion 与当前不一致，或模板中 tax 节点引用在当前体系已无法定位。
- **运行信封**：`methods.run` 向会话注入的分层步骤消息。

## Requirements

### Requirement 1 版本指纹

**User Story:** AS 系统, I want 用确定性指纹标识图谱体系结构, so that 模板可锚定到体系版本。

#### Acceptance Criteria

1. The system SHALL 提供纯函数 `taxonomyVersion(taxonomy)`，基于 stages/forms/categories+items 的 id 骨架计算 sha256 前 12 位十六进制。
2. The fingerprint SHALL 对同一骨架稳定，结构增删改后变化；不含标签文案与 caps 用户数据。

### Requirement 2 模板锚定存储

**User Story:** AS 用户, I want 每条方法论记录其修订号与保存时的体系版本, so that 可追溯模板演进。

#### Acceptance Criteria

1. The `methods` table SHALL 含 `tax_version` 与 `rev` 列（旧库自动 ALTER 补列，默认 `''`/0）。
2. WHEN 保存方法论 (`methods.save`), the system SHALL 以当前模式内置体系的 `taxonomyVersion` 写入 `tax_version`；新建 rev=1，更新 rev=上一版+1。
3. List/get/export SHALL 返回 `taxVersion` 与 `rev`；export 行携带两字段。
4. Import SHALL 保留来源 `taxVersion`（缺失时锚定当前内置体系版本），rev=1。
5. Copy SHALL 锚定当前内置体系版本，rev=1。

### Requirement 3 漂移检测与运行信封

**User Story:** AS 用户, I want 运行模板时看到版本锚定与漂移提示, so that 知道哪些步骤按旧体系降级执行。

#### Acceptance Criteria

1. The system SHALL 提供纯函数 `methodDrift(method, taxonomy)` → `{ drifted, taxChanged, saved, current, missing }`；`missing` 为当前体系无法定位的 tax 节点（含 id/ref/label）。
2. `methods.get` 与 `methods.list` SHALL 附带 `drift`（模式体系可用时）。
3. `methods.run` SHALL 返回 `drift`，且运行信封 SHALL 增加「方法论锚定：rev N ｜ 图谱体系版本 X」行。
4. IF `drift.drifted`, THEN 运行信封 SHALL 增加「版本漂移提示」行，说明版本差异与失配引用步骤（按标签意图降级执行）。
5. IF 无锚点（旧模板 taxVersion 为空）或版本一致且无失配引用, THEN 不输出漂移提示行，信封保持原行为。

### Requirement 4 兼容性

**User Story:** AS 既有用户, I want 旧模板与旧导出文件无需改造即可继续工作。

#### Acceptance Criteria

1. 旧库打开 SHALL 自动补列，旧模板 rev 读取为 0 或缺省时按 1 展示，taxVersion 为空视为未锚定（不报漂移）。
2. 旧导出（无 taxVersion/rev）导入 SHALL 成功并锚定当前体系。
3. 既有 validateMethod/layerMethod/stepLine 行为 SHALL 保持不变。
