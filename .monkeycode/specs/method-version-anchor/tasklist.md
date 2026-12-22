# method-version-anchor Task List

Updated: 2026-12-22

## Tasks

- [x] T1 lib/method.js：`taxonomyVersion(taxonomy)` 骨架指纹 + `methodDrift(method, taxonomy)`
- [x] T2 lib/method.js：`methodRunMessage` 附锚定行 + 漂移提示行（未漂移/未锚定不输出）
- [x] T3 lib/store.js：methods 表 tax_version/rev 列 + 旧库 ALTER 补列 + save/list/get/copy/export/import 贯通
- [x] T4 lib/index.js：methods.validate/save/get/list/copy/import/run 接入锚定与漂移
- [x] T5 test/run.mjs：指纹/漂移/信封/store/endpoints 用例
- [x] T6 文档与版本：README、package.json 1.3.0
- [x] T7 验证：`node test/run.mjs` + 根 `npm run check`
