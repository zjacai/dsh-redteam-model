# Requirements Document — doctor-self-check

Feature Name: doctor-self-check
Updated: 2026-12-22

## Introduction

`doctor` 是 deploy CLI 的离线自检模式：在启动 dsh、导入宿主运行时的前提下完成自诊断之外，提供一条完全离线的健康检查命令。它把本次 dsh 0.3 兼容排查的经验（清单范围判定、构建产物新鲜度、预设链接、profile 登记）产品化，让部署用户在求助前先自助定位断点。

## Glossary

- **交付包**：dsh-redteam-model 仓库根目录（含 `modes/`、`plugins/`、`lib/`、`deploy/`）。
- **清单**：`package.json`（根包或插件包）。
- **已知宿主版本**：`0.2.1-rc.3`、`0.2.2-rc.5`、`0.3.0-rc.2`。
- **严格判定**：semver 匹配不带 `includePrerelease`；**宽松判定**：带 `includePrerelease: true`。兼容范围必须同时通过两种模式（防御不同宿主实现使用不同 semver 配置）。
- **检查项**：doctor 输出的一行结论，级别 `OK` / `WARN` / `FAIL`。

## Requirements

### Requirement 1 离线自检入口

**User Story:** AS 部署用户, I want 一条离线命令检查交付包健康度, so that 出问题时先自诊再求助。

#### Acceptance Criteria

1. WHEN 用户执行 `node deploy/deploy.mjs --doctor`, the deploy CLI SHALL 逐项执行检查并以 `OK/WARN/FAIL <检查项> <明细>` 格式输出每个检查项。
2. The doctor SHALL 全程离线运行（不导入 `@deepseek-ai/*` 运行时包、不访问网络、零新增依赖）。
3. WHEN 全部检查项级别为 OK 或 WARN, the doctor SHALL 以退出码 0 结束。
4. IF 任一检查项为 FAIL, the doctor SHALL 以退出码 1 结束。

### Requirement 2 清单兼容性判定

**User Story:** AS 部署用户, I want 自动校验每个包的 dsh 兼容声明, so that 升级宿主前就发现不兼容清单。

#### Acceptance Criteria

1. The doctor SHALL 对根包与全部插件清单做 dsh 兼容判定：以 `engines.dsh` 为准；缺失时回退检查 peerDependencies 中 `@deepseek-ai/dsh` 与 `@deepseek-ai/dsh-*` 条目。
2. The doctor SHALL 在严格判定与宽松判定两种 semver 模式下，对每个已知宿主版本分别验证兼容范围，任一模式失败即 FAIL。
3. IF dsh 前缀 peer 的范围是裸通配 `*`, the doctor SHALL FAIL 并提示改为显式预发布范围。
4. IF 范围使用 `>=x.y.z-rc.n` 形式且已知宿主版本与该范围基准处于不同 `[major,minor,patch]` 元组, the doctor SHALL FAIL（复现 `0.3.0-rc.2` 对 `>=0.1.0-rc.6` 的严格判定失败类）。
5. IF 范围使用了 `workspace:` 或其它未支持写法, the doctor SHALL 输出 WARN 提示人工确认。

### Requirement 3 构建产物新鲜度

**User Story:** AS 部署用户, I want 检测「拉了新代码但没重新构建」的状态, so that 模式内容与 digest 保持一致。

#### Acceptance Criteria

1. The doctor SHALL 按与 `scripts/build.mjs` 一致的算法（排序遍历、latin1、CRLF 归一、跳过 `lab-t2`）对每个模式目录重算 sha256，并与 `lib/mode-digests.json` 比对。
2. IF 任一模式 digest 与记录不一致, the doctor SHALL FAIL 并提示执行 `npm run build`。
3. IF `lib/mode-digests.json` 缺失或 schema 不合法, the doctor SHALL FAIL。
4. IF 插件清单声明的 `main` 入口文件缺失, the doctor SHALL FAIL 并提示执行对应插件构建。

### Requirement 4 部署面检查

**User Story:** AS 部署用户, I want 检查预设链接与 profile 登记是否完整, so that 模式与插件能被宿主发现。

#### Acceptance Criteria

1. WHEN `$DSH_HOME/.agent-presets` 存在且指向交付包 `modes/` 目录, the doctor SHALL 输出 OK。
2. IF `.agent-presets` 指向其它目录, the doctor SHALL FAIL 并提示重新执行 `node deploy/deploy.mjs`。
3. IF `.agent-presets` 缺失, the doctor SHALL WARN（视为未部署，提示执行部署命令）。
4. WHEN `profiles/web/package.json` 存在, the doctor SHALL 校验每个 `@dsh-external/*` 依赖的 link 目标存在、bundles 列表包含根包与全部宿主平面插件，缺项按缺失严重度输出 FAIL 或 WARN。
5. WHEN 运行时平面已安装, the doctor SHALL 读取已安装 dsh 版本并对全部清单做兼容判定，FAIL 时提示重新执行部署。
6. WHEN `$DSH_HOME/AGENTS.security.md` 缺失, the doctor SHALL WARN 并提示执行部署命令补齐。
7. IF `profiles/web/package.json` 缺失, the doctor SHALL WARN（视为未部署），并跳过 profile 相关检查项。
