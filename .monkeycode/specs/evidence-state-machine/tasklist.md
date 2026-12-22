# evidence-state-machine Task List

Updated: 2026-12-22

## Tasks

- [x] T1 词汇校准：设计文档四级 → store 实际 evidenceLevel（unknown=疑似 / partial=已触发未利用 / confirmed=完整利用链 / impact=影响证明）；status 流转维持既有验证纪律不门控
- [x] T2 sec-enforce lib/index.js：evidenceGate 配置项、EVIDENCE_RANK、pocFileRefs 路径令牌提取、scanFindingUpdate 纯门函数（partial=poc 文件或 evidence-index 关联项；confirmed 加 exp 脚本；impact=impact 字段或 index 影响登记）、buildGuard 接入 redteam_finding_update 分支（readFinding/readEvidenceIndex 注入，缺省零开销）
- [x] T3 apply() 接线：跨插件懒加载 store（getFinding）、evidence-index.md 读取、拒绝走既有 appendLog 审计
- [x] T4 test/run.mjs 增补：升级缺证拒绝/备齐放行/降级放行/同级放行/仅非状态字段放行/他工具零干扰/越界路径判缺失
- [x] T5 版本 1.4.3 → 1.5.0 + README 描述行
- [x] T6 验证：test/run.mjs + npm run check 全量
