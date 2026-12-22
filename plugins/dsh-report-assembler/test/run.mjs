// dsh-report-assembler 离线单测：分组排序 / 六字段契约与缺失标注 / 证据口径徽标 /
// 双格式一致性 / 报告门一致性 / 工作区路径安全 / evidence-index 登记 / 损坏容错。
// 零宿主依赖——render.js 纯函数 + index.js 纯助手；文件存在性用真实 tmpdir。
import assert from "node:assert";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
	EVIDENCE_ORDER, extractPocRefs, evidenceFlags, escapeHtml, groupFindings,
	renderHtml, renderMarkdown, SEVERITY_ORDER
} from "../lib/render.js";
import { appendReportIndex, boardBlocked, safeUnderWorkspace } from "../lib/index.js";

let pass = 0, fail = 0;
const ok = (label, cond) => { if (cond) { pass++; console.log(`ok   ${label}`); } else { fail++; console.log(`FAIL ${label}`); } };

const WS = fs.mkdtempSync(path.join(os.tmpdir(), "report-assembler-ws-"));
const file = (rel, content = "x\n") => { fs.mkdirSync(path.dirname(path.join(WS, rel)), { recursive: true }); fs.writeFileSync(path.join(WS, rel), content); return true; };
const io = { fileExists: (rel) => { const abs = safeUnderWorkspace(WS, rel); return abs !== null && fs.existsSync(abs); }, indexText: "" };

// 1. 排序契约：等级分组升序（疑似→…→影响证明），组内严重度→登记时间→seq
{
	const f = (id, evidenceLevel, severity, createdAt, seq) => ({ id, evidenceLevel, severity, createdAt, seq, title: id });
	const groups = groupFindings([
		f("a-1", "impact", "low", "2026-01-03", 1), f("a-2", "unknown", "high", "2026-01-02", 2),
		f("a-3", "confirmed", "critical", "2026-01-04", 3), f("a-4", "partial", "high", "2026-01-01", 4),
		f("a-5", "confirmed", "low", "2026-01-05", 5), f("a-6", "unknown", "high", "2026-01-02", 6)
	]);
	ok("groups follow the ladder order", groups.map((g) => g.tier).join(",") === "unknown,partial,confirmed,impact");
	ok("ladder constants agree with labels", Object.keys(EVIDENCE_ORDER).length === 4 && EVIDENCE_ORDER.unknown < EVIDENCE_ORDER.partial && EVIDENCE_ORDER.partial < EVIDENCE_ORDER.confirmed && EVIDENCE_ORDER.confirmed < EVIDENCE_ORDER.impact);
	ok("severity order critical before low", SEVERITY_ORDER.critical < SEVERITY_ORDER.low);
	ok("within group sorted by severity then createdAt", groups[0].items.map((x) => x.id).join(",") === "a-2,a-6" && groups[2].items.map((x) => x.id).join(",") === "a-3,a-5");
}

// 2. poc 路径令牌提取：接受工作区相对路径，拒绝绝对/越界
{
	ok("extracts exp and poc refs", JSON.stringify(extractPocRefs("先跑 exp/pentest-1.py，再核对 poc/step.sh 输出")) === JSON.stringify(["exp/pentest-1.py", "poc/step.sh"]));
	ok("rejects absolute and traversal refs", extractPocRefs("cat /etc/passwd; run ../../secret/run.py; run tools/../ok.py").every((ref) => !ref.includes("..") && !path.isAbsolute(ref)));
	ok("plain inline text has no refs", extractPocRefs("curl -s https://x.example/api' OR 1=1--").length === 0);
}

// 3. 证据口径徽标
{
	ok("empty poc => missing", evidenceFlags({ id: "p-1", poc: "", evidenceLevel: "partial" }, io).pocMissing === true);
	ok("inline poc without refs => present", evidenceFlags({ id: "p-1", poc: "curl -s http://x", evidenceLevel: "partial" }, io).pocMissing === false);
	ok("ref to absent file => missing", evidenceFlags({ id: "p-1", poc: "run exp/p-1.py", evidenceLevel: "partial" }, io).pocMissing === true);
	file("exp/p-1.py");
	ok("ref to existing file => present", evidenceFlags({ id: "p-1", poc: "run exp/p-1.py", evidenceLevel: "partial" }, io).pocMissing === false);
	ok("confirmed without exp script => expMissing", evidenceFlags({ id: "p-2", poc: "curl -s http://x", evidenceLevel: "confirmed" }, io).expMissing === true);
	file("exp/p-2.py");
	ok("confirmed with convention exp => exp present", evidenceFlags({ id: "p-2", poc: "curl", evidenceLevel: "confirmed" }, io).expMissing === false);
	ok("partial never needs exp", evidenceFlags({ id: "p-3", poc: "curl", evidenceLevel: "partial" }, io).expMissing === false);
	ok("traversal ref never counts as evidence", evidenceFlags({ id: "p-9", poc: "run ../outside/exp.py", evidenceLevel: "partial" }, io).pocMissing === true);
}

// 4. 六字段契约与缺失标注（Markdown）
{
	file("exp/r-1.py");
	const md = renderMarkdown({
		generatedAt: "2026-12-22 00:00:00Z",
		boardLine: "本会话｜渗透测试(2)",
		targets: ["https://t.example"],
		authNote: "授权语境",
		broken: [],
		boards: [{
			mode: "pentest", modeLabel: "渗透测试", total: 2,
			groups: [{
				tier: "confirmed", tierLabel: "完整利用链", items: [
					{ finding: { id: "r-1", title: "SQL 注入", severity: "critical", evidenceLevel: "confirmed", status: "verified", target: "https://t.example/a", summary: "一句话", description: "成因", poc: "run exp/r-1.py", fix: "参数化查询", evidence: "EV-3", impact: "拖库", verifyNote: "三件套齐", createdAt: "2026-01-01" }, pocMissing: false, expMissing: false },
					{ finding: { id: "r-2", title: "", severity: "high", evidenceLevel: "confirmed", status: "pending", target: "", summary: "", description: "", poc: "", fix: "", createdAt: "2026-01-02" }, pocMissing: true, expMissing: true }
				]
			}]
		}]
	});
	ok("six contract fields present", ["漏洞名称", "漏洞描述", "等级", "地址", "测试过程", "修复建议"].every((k) => md.includes(k)));
	ok("missing fields are explicit", md.includes("> 缺失") && md.includes("- 地址：缺失") && md.includes("- 修复建议：缺失"));
	ok("poc kept verbatim in fence", md.includes("run exp/r-1.py"));
	ok("evidence-missing badge with suspected framing", md.includes("⚠ 证据缺失") && md.includes("疑似口径"));
	ok("exp-missing badge names the convention", md.includes("⚠ 复现脚本缺失") && md.includes("exp/<id>.py"));
	ok("severity and evidence labels rendered", md.includes("严重") && md.includes("完整利用链") && md.includes("已验证"));
	ok("notes lines present", md.includes("附｜证据引用：EV-3") && md.includes("附｜验证注记：三件套齐"));
}

// 5. 双格式一致性 + 转义
{
	const item = { finding: { id: "h-1", title: "<script>alert(1)</script>", severity: "high", evidenceLevel: "impact", status: "verified", target: "https://x", summary: "s", poc: "poc/step.sh", fix: "f", createdAt: "2026-01-01" }, pocMissing: false, expMissing: false };
	file("poc/step.sh");
	const input = () => ({ generatedAt: "t", boardLine: "b", targets: [], authNote: "a", broken: [], boards: [{ mode: "pentest", modeLabel: "渗透测试", total: 1, groups: [{ tier: "impact", tierLabel: "影响证明", items: [item] }] }] });
	const md = renderMarkdown(input());
	const html = renderHtml(input());
	ok("md and html expose the same finding id", md.includes("h-1") && html.includes("h-1"));
	ok("html escapes finding title", html.includes("&lt;script&gt;") && !html.includes("<script>alert"));
	ok("html renders poc in pre/code", html.includes("<pre><code>poc/step.sh</code></pre>"));
}

// 6. 零发现板
{
	const md = renderMarkdown({ generatedAt: "t", boardLine: "b", targets: [], authNote: "a", broken: [], boards: [{ mode: "ctf-solver", modeLabel: "CTF 解题", total: 0, groups: [] }] });
	ok("zero findings line explicit", md.includes("零发现"));
}

// 7. 损坏条目容错：单条 getter 抛错只影响该条
{
	const bad = { get finding() { throw new Error("boom"); } };
	const good = { finding: { id: "g-1", title: "好条目", severity: "low", evidenceLevel: "unknown", status: "pending", target: "t", summary: "s", poc: "", fix: "x" }, pocMissing: true, expMissing: false };
	const md = renderMarkdown({ generatedAt: "t", boardLine: "b", targets: [], authNote: "a", broken: [], boards: [{ mode: "pentest", modeLabel: "渗透测试", total: 2, groups: [{ tier: "unknown", tierLabel: "疑似", items: [bad, good] }] }] });
	ok("broken finding skipped and logged", md.includes("损坏条目清单") && md.includes("boom") && !md.includes("undefined"));
	ok("healthy finding still rendered", md.includes("g-1") && md.includes("好条目"));
}

// 8. 报告门一致性
{
	ok("zero-finding board never blocked", boardBlocked("pentest", 0, "") === undefined);
	ok("redteam has no report gate", boardBlocked("redteam", 5, "") === undefined);
	ok("pentest blocked without P3 pass", boardBlocked("pentest", 3, "# gate-log\n| x | pentest/P1 | pass | - |\n") !== undefined && boardBlocked("pentest", 3, "").includes("P3"));
	ok("pentest unblocked after P3 pass", boardBlocked("pentest", 3, "# gate-log\n| x | pentest/P3 | pass | - |\n") === undefined);
	ok("ctf gate id is flag", boardBlocked("ctf-solver", 1, "").includes("flag"));
}

// 9. 工作区路径安全
{
	ok("relative path resolves", safeUnderWorkspace(WS, "exp/x.py") !== null);
	ok("absolute path rejected", safeUnderWorkspace(WS, "/etc/passwd") === null);
	ok("traversal rejected", safeUnderWorkspace(WS, "../outside/x") === null);
	ok("empty rejected", safeUnderWorkspace(WS, "") === null);
}

// 10. evidence-index 登记：缺节建节、有节追加、不重复建节
{
	const file10 = path.join(WS, "evidence-index.md");
	fs.rmSync(file10, { force: true });
	appendReportIndex(WS, "reports/report.md / reports/report.html（本会话｜pentest 2 条）", "2026-12-22T00:00:00.000Z");
	const once = fs.readFileSync(file10, "utf8");
	ok("section created with stamped line", once.includes("## 报告产物") && once.includes("- 2026-12-22T00:00:00.000Z | report_assemble |"));
	appendReportIndex(WS, "reports/report.html（本会话｜ctf 0 条）", "2026-12-22T00:01:00.000Z");
	const twice = fs.readFileSync(file10, "utf8");
	ok("second line appended under the same single section", (twice.match(/## 报告产物/g) ?? []).length === 1 && twice.includes("ctf 0 条"));
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
