# Design Document — method-version-anchor

Feature Name: method-version-anchor
Updated: 2026-12-22
Plugin: `plugins/dsh-attack-atlas`（version 1.2.2 → 1.3.0）

## Overview

在 `lib/method.js` 增纯函数 `taxonomyVersion(taxonomy)` 与 `methodDrift(method, taxonomy)`；`lib/store.js` 为 methods 表补 `tax_version`/`rev` 两列并贯穿 save/list/get/copy/export/import；`lib/index.js` 在 save/copy/import 写入锚点、在 get/list/run 输出漂移；`methodRunMessage` 增加锚定行与漂移提示行。

## Data Model

methods 表增量列：

| 列 | 类型 | 说明 |
|---|---|---|
| tax_version | TEXT NOT NULL DEFAULT '' | 保存时内置图谱体系指纹（12 hex） |
| rev | INTEGER NOT NULL DEFAULT 0 | 修订号（新建 1，每次保存 +1） |

旧库在 `openStore` 中以 `ALTER TABLE methods ADD COLUMN ...` 逐条补列（已存在忽略）。旧行 tax_version=''、rev=0。

## Functions

### taxonomyVersion(taxonomy)

骨架指纹：`sha256(JSON.stringify({ stages: ids, forms: ids, categories: [{id, items: ids}] })).slice(0,12)`。基于内置 base taxonomy 计算（在 `taxonomyWithCaps` 之前），caps 变更是用户数据、不改变体系版本。

### methodDrift(method, taxonomy)

```js
{ drifted, taxChanged, saved, current, missing: [{ id, ref, label }] }
```
- `saved = method.taxVersion || current`；`taxChanged = !!method.taxVersion && method.taxVersion !== current`。
- `missing`：graph 中 `nt === "tax"` 且 `locate(taxonomy, ref)` 返回 undefined 的节点。
- `drifted = taxChanged || missing.length > 0`。

### methodRunMessage

在「方法论：…」行后插入：
- `方法论锚定：rev ${method.rev || 1} ｜ 图谱体系版本 ${drift.saved}${drift.taxChanged ? `（当前 ${drift.current}）` : ""}`
- 若 `drift.drifted`：`版本漂移提示：…；引用已失配步骤 N 个（label、…），按标签意图降级执行。`

## Store / API Changes

- `saveMethod(st, {..., taxVersion})`：existing 查询带 rev/tax_version；rev = existing ? rev+1 : 1；tax_version = taxVersion || existing?.tax_version || ""；返回 `{ id, created, rev, taxVersion }`。
- `listMethods` / `getMethod`：SELECT 含 `tax_version AS taxVersion, rev`；返回对象带两字段。
- `copyMethod(st, id, taxVersion = "")`：透传 taxVersion。
- `exportMethods`：行含 taxVersion、rev。
- `importMethods`：saveMethod 透传 row.taxVersion（index.js 在调用前对缺失的做当前体系锚定）与 rev 由 saveMethod 赋 1。
- index.js：
  - `methods.validate` 返回 `taxVersion`。
  - `methods.save` 写入 `taxonomyVersion(base)`，返回 rev/taxVersion。
  - `methods.get`：附 `drift`（模式体系可用时）。
  - `methods.list`：每项附 `drift`。
  - `methods.copy`：锚定当前体系。
  - `methods.import`：base 可用的行，缺 taxVersion 时写 `taxonomyVersion(base)`。
  - `methods.run`：返回 `drift`；methodRunMessage 自动产锚定/漂移行。

## Compatibility

旧模板 taxVersion='' → 不报 taxChanged；rev 0 按 1 展示。旧导出导入缺 taxVersion 时锚定当前。既有校验/分层/步骤渲染不变。

## Testing

`test/run.mjs` 增用例：指纹稳定性与结构变化敏感性；methodDrift 四分支（未锚定一致/版本漂移/引用失配/双清）；methodRunMessage 锚定行有无漂移行；store 的 rev 自增与字段往返；endpoints save/get/list/copy/import/run 的锚定与漂移输出。
