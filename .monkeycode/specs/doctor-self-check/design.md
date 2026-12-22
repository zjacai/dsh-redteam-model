# doctor-self-check Technical Design

Feature Name: doctor-self-check
Updated: 2026-12-22

## Description

deploy CLI 新增 `--doctor` 模式：零依赖、离线执行五组检查（清单兼容、构建新鲜度、插件产物、预设链接、profile 登记），输出 `OK/WARN/FAIL` 行并聚合退出码。纯检查函数与 CLI 分发解耦，可直接被 node:test 覆盖。

## Architecture

```mermaid
graph LR
    A["deploy.mjs --doctor"] --> B["collectDoctorChecks(root, dshHome)"]
    B --> C["manifestChecks"]
    B --> D["buildFreshnessChecks"]
    B --> E["deploymentChecks"]
    C --> F["semverMini 严格/宽松双判定"]
    D --> G["digestDirectory 复算"]
    E --> H["preset link / profile / runtime / AGENTS.security.md"]
    B --> I["reporter + exit code"]
```

## Components and Interfaces

### 1. `deploy/doctor.mjs`（新文件，纯 ESM，零依赖）

导出可测纯函数：

- `semverMiniSatisfies(version, range)` — 支持范围子集：
  - `\|` 分隔的 OR 列表；
  - 每个备选支持 `^x.y.z-rc.n` / `>=x.y.z-rc.n` / `x.y.z` 精确与 `*`；
  - 对每个备选在严格与宽松两种语义下分别判定，返回 `{ strictOk, looseOk }`；
  - `*` 对预发布版本两种语义均判 false（复现本周事故类）；
  - `>=x.y.z-rc.n` 跨元组在严格语义下 false（同上）。
- `checkManifestCompatibility(manifest, knownVersions)` — 按 `engines.dsh` 优先、dsh 前缀 peer 回退的顺序取范围；裸 `*` peer 直接 FAIL；`workspace:` WARN。返回检查项数组。
- `computeModeDigest(directory)` — 与 `scripts/build.mjs` `digestDirectory` 同算法（排序遍历、`d\0child\0` / `f\0child\0\0` 帧、latin1、CRLF→LF、跳过 `lab-t2`）。
- `checkBuildFreshness(root)` — 重算各模式 digest 并比对 `lib/mode-digests.json`；同时校验每个插件 `main` 入口文件存在。
- `checkDeployment(root, dshHome)` — `.agent-presets` 链接目标、`profiles/web/package.json` 的 `@dsh-external/*` link 存在性与 bundles 完整性、已安装 dsh 版本对全部清单的兼容判定、`AGENTS.security.md` 存在性。
- `collectDoctorChecks({ root, dshHome, knownVersions })` — 聚合全部检查项，返回 `{ items, exitCode }`。

### 2. `deploy/deploy.mjs` 接线

`MODE === '--doctor'` 分支：动态 `import('./doctor.mjs')`，以 `MODEL_ROOT` 与 `DSH_HOME` 调用 `collectDoctorChecks`，逐行打印后 `process.exit(exitCode)`。

## Data Models

```ts
interface CheckItem {
  level: 'OK' | 'WARN' | 'FAIL'
  name: string      // 例：manifest:dsh-mcp-studio、build:pentest、link:.agent-presets
  detail: string    // 人读明细与修复指引
}
interface CollectResult { items: CheckItem[]; exitCode: 0 | 1 }
```

## Correctness Properties

1. 任一 FAIL 项存在时 `exitCode === 1`，否则 0。
2. `semverMiniSatisfies('0.3.0-rc.2', '>=0.1.0-rc.6')` 严格判定为 false（本设计的回归锚点）。
3. `semverMiniSatisfies('0.3.0-rc.2', '^0.3.0-rc.1')` 严格与宽松均为 true。
4. digest 复算结果与 `npm run build` 产物逐字节一致（同算法实现）。
5. doctor 全程只读文件系统，零写入。

## Error Handling

- 清单不可读 / JSON 非法 → 该包输出 FAIL（`manifest:<name>`）。
- `$DSH_HOME` 不存在 → 部署面检查降级为 WARN（未部署）并跳过后续 profile 项。
- `lib/mode-digests.json` 缺失 / schema 非法 → FAIL `build:mode-digests`。
- 未知范围写法 → WARN，明确「人工确认」，避免误报阻断。

## Test Strategy

`tests/doctor.test.mjs`（node:test，临时目录夹具）：

1. 通配 peer `*` → FAIL 项存在且含修复提示。
2. `>=0.1.0-rc.6` 对 `0.3.0-rc.2` 严格失败 → FAIL；`^0.3.0-rc.1 || ^0.2.2-rc.5` 全通过。
3. 构造假模式目录 + tamper 一个文件 → digest 不一致 FAIL；与 `scripts/build.mjs` 算法对拍同一目录结果一致。
4. 伪造 `$DSH_HOME`（链接指向错误目录 / profile 缺依赖）→ 对应 FAIL；空目录 → WARN 路径。
5. `exitCode` 聚合：全 OK/WARN → 0；注入一条 FAIL → 1。

## References

[^1]: (scripts/build.mjs#L58-L99) — digestDirectory 与 buildModeDigests 的权威算法。
[^2]: (deploy/verify-deployment.mjs#L1-L11) — 离线校验的既有分层与输出风格。
[^3]: (deploy/deploy.mjs#L74-L93) — `detectDshRuntimeVersion` 的候选路径，doctor 运行时版本读取复用。
