# Requirements Document — report-assembler

Feature Name: report-assembler
Updated: 2026-12-22

## Introduction

新增宿主平面插件 `dsh-report-assembler`：把 `dsh-redteam-results` 登记的 findings、任务工作区 `evidence-index` 与 `gate-log` 自动装配为可交付的安全测试报告（Markdown + HTML），补上 workflow 的最后一公里。报告按验证等级分组、证据缺失显式标注，交付前人工拼装成本归零。

## Glossary

- **finding**：经 `redteam_finding_register` 登记到成果页的一条漏洞记录（title/severity/target/summary/type/poc/fix/status/verifyNote）。
- **验证等级**：疑似 → 已触发未利用 → 完整利用链 → 影响证明（与各模式 playbook 的验证纪律一致）。
- **证据工件**：poc 请求包/复现脚本等落在任务工作区的文件路径引用。
- **报告契约字段**：漏洞名称、漏洞描述、等级、地址、测试过程、修复建议。

## Requirements

### Requirement 1 报告装配工具

**User Story:** AS 安全模式会话, I want 一条命令把本工作区成果装配成报告, so that 交付物直接生成。

#### Acceptance Criteria

1. WHEN 会话调用 `report_assemble` 且传入任务工作区与可选模式清单, the plugin SHALL 从 `dsh-redteam-results` 存储读取该工作区全部登记 findings 并装配报告。
2. The plugin SHALL 在任务工作区 `reports/` 目录生成 `report.md` 与 `report.html`，并把生成路径登记进 `evidence-index.md`。
3. The report SHALL 附元信息头：生成时间、模式清单、锚定目标列表、授权语境提示（仅在授权语境下交付）。

### Requirement 2 分组与排序

**User Story:** AS 报告读者, I want findings 按验证等级与严重度排列, so that 结论可信度一目了然。

#### Acceptance Criteria

1. The report SHALL 按验证等级分组：疑似 → 已触发未利用 → 完整利用链 → 影响证明。
2. 组内 findings SHALL 按严重度 严重 → 高 → 中 → 低 排序，同级按登记时间升序。

### Requirement 3 报告契约字段

**User Story:** AS 报告读者, I want 每个发现包含完整六字段, so that 可人工复现与定级。

#### Acceptance Criteria

1. Each finding 章节 SHALL 包含报告契约六字段：漏洞名称、漏洞描述、等级、地址、测试过程、修复建议；数据缺项 SHALL 显式标注「缺失」。
2. The 测试过程 字段 SHALL 保留登记的 poc 全文或其文件引用路径。

### Requirement 4 证据缺失标注

**User Story:** AS 安全研究员, I want 报告自动暴露证据缺口, so that 未验证结论不冒充已验证。

#### Acceptance Criteria

1. IF finding 的 poc 字段为空、或 poc 引用的文件在任务工作区不存在, the 章节 SHALL 标注「证据缺失」并以疑似口径呈现。
2. IF finding 状态为完整利用链或影响证明但 exp 复现脚本文件缺失, the 章节 SHALL 标注「复现脚本缺失」。

### Requirement 5 零发现与容错

**User Story:** AS 会话, I want 装配过程对空数据与坏数据有确定行为, so that 报告始终可用。

#### Acceptance Criteria

1. IF 请求的模式没有任何 finding, the 对应章节 SHALL 输出显式「零发现」状态行。
2. WHEN 单条 finding 数据损坏导致渲染失败, the plugin SHALL 跳过该条、在报告末尾累积「损坏条目」清单并继续输出其余内容。

### Requirement 6 挂载与部署

**User Story:** AS 部署用户, I want 插件随合集自动部署, so that 十个安全模式都能装配报告。

#### Acceptance Criteria

1. The plugin SHALL 以宿主平面 bundle 挂载（全模式可见），登记进 deploy 插件清单与 profile bundles。
2. The plugin SHALL 复用合集既有插件布局与零新增运行时依赖约束（HTML 由模板字符串生成）。
