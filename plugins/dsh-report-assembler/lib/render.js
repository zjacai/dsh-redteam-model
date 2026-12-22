// dsh-report-assembler — 纯渲染层（零 IO、零依赖）。
//
// 输入是「已装配」的板式结构（index.js 负责取数与证据存在性校验），输出恒为
// Markdown 与 HTML 双格式，两格式板式集合与条目顺序一致。单条渲染异常被捕获
// 进 broken 清单，其余条目照常输出。
//
// 排序契约（需求 2）：板内按证据等级分组（疑似→已触发未利用→完整利用链→影响证明），
// 组内按严重度 严重→高→中→低，同级按登记时间升序。
import path from "node:path";

/** 严重度展示名与排序（小值在前）。 */
export const SEVERITY_LABELS = { critical: "严重", high: "高", medium: "中", low: "低" };
export const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

/** 证据等级四档（store EVIDENCE_LEVELS 同序）：展示名 + 排序（小值在前=疑似优先）。 */
export const EVIDENCE_LABELS = { unknown: "疑似", partial: "已触发未利用", confirmed: "完整利用链", impact: "影响证明" };
export const EVIDENCE_ORDER = { unknown: 0, partial: 1, confirmed: 2, impact: 3 };

/** 状态展示名（产物型模式各自本体词并入一表；未知值原样返回）。 */
export const STATUS_LABELS = {
	pending: "待验证", "code-reviewed": "已复核", verified: "已验证", "false-positive": "误报",
	fixed: "已修复", suspect: "疑似", stuck: "卡点", detected: "被检出"
};

export const MODE_LABELS = {
	redteam: "研究员", pentest: "渗透测试", "code-audit": "代码审计", "binary-analysis": "二进制分析",
	"attack-defense": "攻防评估", "av-evasion": "免杀对抗", "incident-response": "应急溯源",
	"cloud-security": "云安全攻防", "ctf-solver": "CTF 解题"
};

const MISSING = "缺失";

export function escapeHtml(text) {
	return String(text ?? "")
		.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
		.replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

export function modeLabel(mode) {
	return MODE_LABELS[mode] ?? String(mode ?? "");
}

export function severityLabel(severity) {
	return SEVERITY_LABELS[severity] ?? String(severity ?? "");
}

export function statusLabel(status) {
	return STATUS_LABELS[status] ?? String(status ?? "");
}

export function evidenceLabel(level) {
	return EVIDENCE_LABELS[level] ?? String(level ?? "");
}

// 路径令牌：段为「字母数字开头」或「..」（父目录段），末段带可执行/文档类扩展名。
// 越界令牌（含 ..）会被识别并由 extractPocRefs 拒收——它们可令证据判定为缺失。
const POC_REF_RE = /(^|[\s"'`(=，。；>])((?:(?:\.\.|[A-Za-z0-9][\w.-]*)\/)+[\w@%+=.,~-]+\.(?:py|sh|ps1|bat|js|ts|php|jsp|asp|aspx|java|rb|pl|txt|md|json|csv|log|pcap|pcapng|har|xml|yaml|yml|bin|exe|dll|so|zip|tar|gz))\b/gm;

/** 原始路径令牌（未过滤，仅去重）——用于区分「内联文本」与「有令牌但全部越界」。 */
export function extractPocTokens(text) {
	const seen = new Set();
	for (const m of String(text ?? "").matchAll(POC_REF_RE)) seen.add(m[2]);
	return [...seen];
}

/** 从自由文本提取相对路径令牌（poc/exp/artifacts/evidence 风格）。
 *  拒绝绝对路径与含 .. 的令牌（越界引用一律不算工作区证据）。 */
export function extractPocRefs(text) {
	return extractPocTokens(text).filter((ref) => !ref.includes("..") && !path.isAbsolute(ref));
}

/** 板内分组与排序。返回 [{ tier, tierLabel, items }]（等级升序），组内 items 按严重度→登记时间。 */
export function groupFindings(findings) {
	const groups = new Map();
	for (const finding of Array.isArray(findings) ? findings : []) {
		const tier = finding && typeof finding.evidenceLevel === "string" && finding.evidenceLevel in EVIDENCE_ORDER ? finding.evidenceLevel : "unknown";
		if (!groups.has(tier)) groups.set(tier, []);
		groups.get(tier).push(finding);
	}
	const severityKey = (f) => SEVERITY_ORDER[f.severity] ?? 9;
	const timeKey = (f) => String(f.createdAt ?? "");
	const seqKey = (f) => Number(f.seq ?? 0);
	return [...groups.entries()]
		.sort((a, b) => (EVIDENCE_ORDER[a[0]] ?? 9) - (EVIDENCE_ORDER[b[0]] ?? 9))
		.map(([tier, items]) => ({
			tier,
			tierLabel: evidenceLabel(tier),
			items: items.sort((a, b) => severityKey(a) - severityKey(b) || timeKey(a).localeCompare(timeKey(b)) || seqKey(a) - seqKey(b))
		}));
}

/** 装配每条 finding 的证据口径标注（需求 4）。
 *  io.fileExists(rel) 由调用方注入（工作区内存在性，含越界拒绝）；
 *  io.indexText 为 evidence-index.md 全文（缺失传 ""）。
 *  返回 { pocMissing, expMissing }：调用方以「证据缺失」「复现脚本缺失」徽标传入渲染。 */
export function evidenceFlags(finding, io) {
	const poc = String(finding?.poc ?? "");
	const tokens = extractPocTokens(poc);
	const refs = extractPocRefs(poc);
	const existing = refs.filter((rel) => { try { return !!io?.fileExists?.(rel); } catch { return false; } });
	const pocMissing = poc.trim() === "" || (tokens.length > 0 && existing.length === 0);
	const expConvention = `exp/${finding?.id ?? ""}.py`;
	let expExists = false;
	try { expExists = !!io?.fileExists?.(expConvention); } catch { expExists = false; }
	if (!expExists && existing.some((rel) => rel.startsWith("exp/"))) expExists = true;
	const expMissing = (finding?.evidenceLevel === "confirmed" || finding?.evidenceLevel === "impact") && !expExists;
	return { pocMissing, expMissing };
}

function sixFields(item) {
	const f = item.finding ?? {};
	const desc = [String(f.summary ?? "").trim(), String(f.description ?? "").trim()].filter(Boolean).join("；") || MISSING;
	const poc = String(f.poc ?? "").trim();
	const verifyNote = String(f.verifyNote ?? "").trim();
	const evidence = String(f.evidence ?? "").trim();
	const impact = String(f.impact ?? "").trim();
	const cvss = String(f.cvss ?? "").trim();
	return {
		id: String(f.id ?? "?"),
		title: String(f.title ?? "").trim() || MISSING,
		severity: severityLabel(f.severity),
		evidence: evidenceLabel(f.evidenceLevel),
		status: statusLabel(f.status),
		target: String(f.target ?? "").trim() || MISSING,
		description: desc,
		poc: poc || MISSING,
		pocRaw: poc,
		fix: String(f.fix ?? "").trim() || MISSING,
		notes: [
			evidence ? `证据引用：${evidence}` : "",
			impact ? `影响证明：${impact}` : "",
			cvss ? `CVSS：${cvss}` : "",
			verifyNote ? `验证注记：${verifyNote}` : ""
		].filter(Boolean)
	};
}

function boardMd(board, broken) {
	const lines = [];
	if (board.blocked) {
		lines.push(`## ${board.modeLabel}（${board.total} 条登记）`, "", `> 未装配：${board.blocked}`, "");
		return lines.join("\n");
	}
	if (board.groups.length === 0) {
		lines.push(`## ${board.modeLabel}（0 条）`, "", "> 零发现：本板本次装配范围内无登记 findings。", "");
		return lines.join("\n");
	}
	lines.push(`## ${board.modeLabel}（${board.total} 条）`, "");
	for (const group of board.groups) {
		lines.push(`### ${group.tierLabel}（${group.items.length} 条）`, "");
		for (const item of group.items) {
			const itemId = (() => { try { return String(item?.finding?.id ?? "?"); } catch { return "?"; } })();
			let v;
			try { v = sixFields(item); } catch (err) {
				broken.push({ mode: board.mode, id: itemId, error: err?.message ?? String(err) });
				continue;
			}
			lines.push(`#### ${v.id}｜漏洞名称：${v.title}`, "");
			lines.push(
				`- 等级：${v.severity}（证据等级：${v.evidence}｜状态：${v.status}）`,
				`- 地址：${v.target}`,
				`- 漏洞描述：${v.description}`,
				`- 测试过程：`,
				""
			);
			if (v.poc === MISSING) lines.push(`  > ${MISSING}`, "");
			else lines.push("  ```", ...v.pocRaw.split("\n").map((l) => `  ${l}`), "  ```", "");
			lines.push(`- 修复建议：${v.fix}`);
			for (const note of v.notes) lines.push(`- 附｜${note}`);
			if (item.pocMissing) lines.push(`- ⚠ 证据缺失：poc 为空或引用文件在工作区不存在——本条以疑似口径呈现，交付前人工复核`);
			if (item.expMissing) lines.push(`- ⚠ 复现脚本缺失：完整利用链/影响证明需 exp/<id>.py（或 poc 引用的 exp/ 脚本）在工作区真实存在`);
			lines.push("");
		}
	}
	return lines.join("\n");
}

/** Markdown 渲染。单条 finding 异常 → 跳过并累积 broken；整板异常兜底为占位。 */
export function renderMarkdown(input) {
	const lines = [
		"# 安全测试成果报告", "",
		`- 生成时间：${input.generatedAt}`,
		`- 装配范围：${input.boardLine}`,
		`- 锚定目标：${input.targets.length > 0 ? input.targets.join("、") : "（未登记）"}`,
		`- 授权提示：${input.authNote}`, ""
	];
	for (const board of input.boards) {
		let text;
		try { text = boardMd(board, input.broken); } catch (err) {
			input.broken.push({ mode: board.mode, id: "", error: err?.message ?? String(err) });
			text = `## ${board.modeLabel}\n\n> 本板渲染失败，已计入损坏条目清单。\n`;
		}
		lines.push(text);
	}
	if (input.broken.length > 0) {
		lines.push(`## 损坏条目清单（${input.broken.length} 条）`, "");
		for (const b of input.broken) lines.push(`- ${b.mode}${b.id ? `/${b.id}` : ""}：${b.error}`);
		lines.push("");
	}
	return lines.join("\n");
}

function boardHtml(board, broken) {
	const esc = escapeHtml;
	if (board.blocked) return `<section class="board"><h2>${esc(board.modeLabel)}（${board.total} 条登记）</h2><p class="blocked">未装配：${esc(board.blocked)}</p></section>`;
	if (board.groups.length === 0) return `<section class="board"><h2>${esc(board.modeLabel)}（0 条）</h2><p class="zero">零发现：本板本次装配范围内无登记 findings。</p></section>`;
	const out = [`<section class="board"><h2>${esc(board.modeLabel)}（${board.total} 条）</h2>`];
	for (const group of board.groups) {
		out.push(`<h3>${esc(group.tierLabel)}（${group.items.length} 条）</h3>`);
		for (const item of group.items) {
			const itemId = (() => { try { return String(item?.finding?.id ?? "?"); } catch { return "?"; } })();
			let v;
			try { v = sixFields(item); } catch (err) {
				broken.push({ mode: board.mode, id: itemId, error: err?.message ?? String(err) });
				continue;
			}
			out.push(`<article class="finding"><h4>${esc(v.id)}｜漏洞名称：${esc(v.title)}</h4><ul>`);
			out.push(`<li>等级：${esc(v.severity)}（证据等级：${esc(v.evidence)}｜状态：${esc(v.status)}）</li>`);
			out.push(`<li>地址：${esc(v.target)}</li>`);
			out.push(`<li>漏洞描述：${esc(v.description)}</li>`);
			out.push(v.poc === MISSING ? `<li>测试过程：<span class="missing">${MISSING}</span></li>` : `<li>测试过程：</li></ul><pre><code>${esc(v.pocRaw)}</code></pre><ul>`);
			out.push(`<li>修复建议：${esc(v.fix)}</li>`);
			for (const note of v.notes) out.push(`<li>附｜${esc(note)}</li>`);
			if (item.pocMissing) out.push(`<li class="warn">证据缺失：poc 为空或引用文件在工作区不存在——本条以疑似口径呈现，交付前人工复核</li>`);
			if (item.expMissing) out.push(`<li class="warn">复现脚本缺失：完整利用链/影响证明需 exp/&lt;id&gt;.py（或 poc 引用的 exp/ 脚本）在工作区真实存在</li>`);
			out.push(`</ul></article>`);
		}
	}
	out.push(`</section>`);
	return out.join("\n");
}

const HTML_SHELL = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>安全测试成果报告</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:0 auto;max-width:960px;padding:24px;line-height:1.6;color:#1f2430}
h1{border-bottom:2px solid #2b6cb0;padding-bottom:8px}
h2{margin-top:32px;background:#edf2f7;padding:8px 12px;border-left:4px solid #2b6cb0}
h3{margin-top:20px;color:#2c5282}
h4{margin:18px 0 6px}
article.finding{border:1px solid #d6e0ea;border-radius:8px;padding:12px 16px;margin:14px 0}
pre{background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;overflow:auto}
ul{margin:6px 0;padding-left:20px}
.warn{color:#b45309;font-weight:600}
.missing{color:#9b2c2c;font-weight:600}
.blocked,.zero{color:#4a5568;background:#f7fafc;border-left:4px solid #a0aec0;padding:8px 12px}
.meta{color:#4a5568;font-size:.95em}
</style></head><body>
{{BODY}}
</body></html>`;

/** HTML 渲染：与 Markdown 同一数据、同一顺序（正确性性质 1）。 */
export function renderHtml(input) {
	const esc = escapeHtml;
	const parts = [
		`<h1>安全测试成果报告</h1>`,
		`<div class="meta"><ul>`,
		`<li>生成时间：${esc(input.generatedAt)}</li>`,
		`<li>装配范围：${esc(input.boardLine)}</li>`,
		`<li>锚定目标：${esc(input.targets.length > 0 ? input.targets.join("、") : "（未登记）")}</li>`,
		`<li>授权提示：${esc(input.authNote)}</li>`,
		`</ul></div>`
	];
	for (const board of input.boards) {
		try { parts.push(boardHtml(board, input.broken)); } catch (err) {
			input.broken.push({ mode: board.mode, id: "", error: err?.message ?? String(err) });
			parts.push(`<section class="board"><h2>${esc(board.modeLabel)}</h2><p class="blocked">本板渲染失败，已计入损坏条目清单。</p></section>`);
		}
	}
	if (input.broken.length > 0) {
		parts.push(`<section class="board"><h2>损坏条目清单（${input.broken.length} 条）</h2><ul>`);
		for (const b of input.broken) parts.push(`<li>${esc(b.mode)}${b.id ? `/${esc(b.id)}` : ""}：${esc(b.error)}</li>`);
		parts.push(`</ul></section>`);
	}
	return HTML_SHELL.replace("{{BODY}}", parts.join("\n"));
}
