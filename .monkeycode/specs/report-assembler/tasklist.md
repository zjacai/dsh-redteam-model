# report-assembler Task List

Updated: 2026-12-22

## Tasks

- [x] T1 调研：store 接口（evidenceLevel 四档/statuses/跨会话 API）、跨插件 import 方式、sec-enforce 报告门导出（REPORT_GATE/gateLogHasPass）
- [x] T2 插件骨架：package.json（engines OR 范围/peer dsh-tools + redteam-results + sec-enforce）/cordis.patch.yml（inject tools）/README
- [x] T3 lib/render.js 纯渲染：分组排序（等级序 疑似→…→影响证明；severity 严重→低）、六字段契约（缺项显式标注）、证据缺失/复现脚本缺失标注、零发现、损坏条目容错、md+html 双格式
- [x] T4 lib/index.js report_assemble 工具：workspace/modes/scope/format 参数、报告门一致性检查（有 findings 且配置了报告门未过 → 该板未装配并注明）、写 reports/、登记 evidence-index
- [x] T5 test/run.mjs：分组排序/缺项标注/证据缺失/容错/双格式一致性/门拦截/零发现
- [x] T6 部署面：deploy.mjs PLUGINS、verify-deployment.mjs DELIVERED、README 插件表与计数（十七→十八）
- [x] T7 验证：插件 test/run.mjs + npm run check 全量 + 冒烟装载
