# dsh-report-assembler — 成果报告装配器

`report_assemble` 一条命令把登记 findings 装配为可交付报告：`<workspace>/reports/report.md` + `report.html`（模板字符串生成，零新增运行时依赖），并把产物登记进 `evidence-index.md` 的「报告产物」节。

## 参数

| 参数 | 缺省 | 说明 |
|------|------|------|
| `modes` | 当前会话模式 | 装配的模式板清单（如 `["pentest","code-audit"]`） |
| `scope` | `session` | `session`=本会话登记；`all`=该模式跨会话全表（总控汇总） |
| `workspace` | 会话 cwd | 任务工作区 |
| `format` | `both` | `md` / `html` / `both` |

## 装配规则

- **分组排序**：按证据等级分组（疑似 → 已触发未利用 → 完整利用链 → 影响证明），组内按严重度 严重→高→中→低，同级按登记时间升序。
- **六字段契约**：漏洞名称 / 漏洞描述 / 等级 / 地址 / 测试过程（poc 全文，代码围栏） / 修复建议；数据缺项显式标注「缺失」；附注行带证据引用、影响证明、CVSS、验证注记。
- **证据口径**：poc 为空、或 poc 引用的工作区文件不存在 → 「证据缺失」并以疑似口径呈现；confirmed/impact 等级缺 `exp/<id>.py`（或 poc 引用的 `exp/` 脚本）→ 「复现脚本缺失」。越界/绝对路径引用一律不算工作区证据。
- **报告门一致性**：有 findings 的板先复用 `dsh-sec-enforce` 的 `REPORT_GATE` + `gateLogHasPass` 查 gate-log——未过门的板不装配，报告中注明修法（零发现板不查门，避免空板死锁）。
- **容错**：单条渲染异常跳过并进报告末尾「损坏条目清单」，其余照常输出。
- **元信息头**：生成时间、装配范围、锚定目标、授权语境提示。

## 数据面

只读 `@dsh-external/dsh-redteam-results/store`（`~/.dsh/redteam-results/results.db`，与成果页/总控共享同一路径）。装配器只消费登记数据，不写库。

## 测试

```bash
cd plugins/dsh-report-assembler && node test/run.mjs
```
