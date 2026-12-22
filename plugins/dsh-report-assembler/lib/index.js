// dsh-report-assembler — 成果报告装配器（宿主平面，全模式可见）。
//
// report_assemble 一条命令把本会话（或跨会话）登记的 findings 装配为交付报告：
//   数据源   @dsh-external/dsh-redteam-results/store（SQLite，~/.dsh/redteam-results/results.db）
//   分组排序 疑似→已触发未利用→完整利用链→影响证明；组内严重度→登记时间（render.js）
//   证据口径 poc 为空/引用文件不存在 → 「证据缺失」疑似口径；confirmed/impact 缺 exp 脚本 → 「复现脚本缺失」
//   产物     <workspace>/reports/report.md + report.html，并登记 evidence-index.md「报告产物」节
//   纪律     有 findings 的板先查报告门（复用 sec-enforce 的 REPORT_GATE + gateLogHasPass），
//            未过门该板不装配（与 sec-enforce 报告门同一条纪律的装配侧落实）；零发现板不查门。
//
// HTML 由模板字符串生成，零新增运行时依赖。

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { defineTool } from "@deepseek-ai/dsh-tools";
import { REPORT_GATE, gateLogHasPass } from "@dsh-external/dsh-sec-enforce";
import { evidenceFlags, groupFindings, modeLabel, renderHtml, renderMarkdown } from "./render.js";

const name = "dsh-report-assembler";
const inject = ["tools"];

// 与 dsh-redteam-results 的 DB_PATH、dsh-stage-gate 的 openResults 路径保持一致（三处同步）。
const RESULTS_DB = () => path.join(os.homedir(), ".dsh", "redteam-results", "results.db");

/** 工作区内相对路径安全解析：越界（绝对路径/..）返回 null——越界引用一律不算证据。 */
export function safeUnderWorkspace(workspace, rel) {
	if (typeof rel !== "string" || rel === "" || path.isAbsolute(rel) || rel.includes("..")) return null;
	const abs = path.resolve(path.resolve(workspace), rel);
	const relToWs = path.relative(path.resolve(workspace), abs);
	if (relToWs.startsWith("..")) return null;
	return abs;
}

/** 报告门一致性判定（导出供测试）：有 findings 且配置了报告门且 gate-log 无 pass → 拦装配。 */
export function boardBlocked(mode, total, gateLogText) {
	if (total === 0) return undefined;
	const gateId = REPORT_GATE[mode];
	if (gateId === undefined) return undefined;
	if (gateLogHasPass(gateLogText, mode, gateId)) return undefined;
	return `先过报告门：调 stage_gate 过 ${mode} 的 ${gateId} 门（gate-log.md 出现 "${mode}/${gateId} | pass" 后重跑 report_assemble）——本板 ${total} 条已登记暂不进报告`;
}

function readGateLog(workspace) {
	try { return fs.readFileSync(path.join(workspace, "gate-log.md"), "utf8"); } catch { return ""; }
}

function readEvidenceIndex(workspace) {
	try { return fs.readFileSync(path.join(workspace, "evidence-index.md"), "utf8"); } catch { return ""; }
}

function resolvePreset(ctx, agent) {
	try { const preset = ctx.agentPresets?.composedPreset?.(agent.ctx); if (typeof preset === "string") return preset; } catch { /* 组合未就绪 */ }
	return agent?.session?.header?.agentPreset;
}

/** evidence-index.md「报告产物」节登记（导出供测试）。幂等：缺节先建节。 */
export function appendReportIndex(workspace, line, now = new Date().toISOString()) {
	const file = path.join(workspace, "evidence-index.md");
	let text = "";
	try { text = fs.readFileSync(file, "utf8"); } catch { text = "# evidence-index\n"; }
	const stamped = `- ${now} | report_assemble | ${line}\n`;
	if (!text.includes("## 报告产物")) {
		text = `${text.replace(/\s*$/, "")}\n\n## 报告产物\n${stamped}`;
	} else {
		text = `${text.replace(/\s*$/, "")}\n${stamped}`;
	}
	fs.mkdirSync(path.dirname(file), { recursive: true });
	fs.writeFileSync(file, text, "utf8");
}

function apply(ctx) {
	const MODES = ["redteam", "pentest", "code-audit", "binary-analysis", "attack-defense", "av-evasion", "incident-response", "cloud-security", "ctf-solver"];
	ctx.tools.register(defineTool({
		name: "report_assemble",
		description: "把已登记 findings 一键装配为交付报告（Markdown + HTML 双格式，写 <workspace>/reports/，并登记 evidence-index）。按证据等级分组（疑似→已触发未利用→完整利用链→影响证明）、组内按严重度排序；poc 为空或引用文件缺失的条目自动标「证据缺失」并以疑似口径呈现。有 findings 的板需先过本模式报告门（stage_gate），未过门的板不装配并在报告中注明。",
		parameters: {
			modes: { type: "array", items: { type: "string" }, description: "装配的模式板清单（缺省=当前会话模式；如 [\"pentest\",\"code-audit\"]）" },
			scope: { type: "string", enum: ["session", "all"], description: "session=本会话登记（缺省）；all=该模式跨会话全表（总控汇总用）" },
			workspace: { type: "string", description: "任务工作区（缺省=当前会话 cwd）" },
			format: { type: "string", enum: ["both", "md", "html"], description: "产物格式（缺省 both 双格式）" }
		},
		output: {
			schema: { type: "object", additionalProperties: true, properties: { ok: { type: "boolean", required: true } } },
			render: (_a, v) => [{
				type: "text",
				text: v.ok
					? `报告已装配：${v.boardLine}；产物 ${v.written.join(" + ")}${v.brokenCount ? `（损坏条目 ${v.brokenCount} 条，见报告末尾清单）` : ""}${v.indexLogged ? "；已登记 evidence-index「报告产物」" : ""}`
					: `装配失败：${v.error}`
			}]
		},
		async execute(args, exec) {
			try {
				const agent = exec?.agent;
				const sessionId = agent?.session?.id;
				const sessionMode = resolvePreset(ctx, agent);
				const workspace = typeof args?.workspace === "string" && args.workspace.trim() ? args.workspace.trim() : agent?.session?.header?.cwd;
				if (!workspace || !fs.existsSync(workspace)) return { ok: false, error: "无法确定任务工作区（会话 cwd 缺失且未显式传 workspace，或目录不存在）" };
				if (!sessionId && args?.scope !== "all") return { ok: false, error: "无法解析当前会话（工具需在会话内调用；跨会话汇总请显式 scope=all）" };

				const requested = Array.isArray(args?.modes) && args.modes.length > 0 ? args.modes.map((m) => String(m)) : [sessionMode && MODES.includes(sessionMode) ? sessionMode : "redteam"];
				const modes = requested.filter((m) => MODES.includes(m));
				if (modes.length === 0) return { ok: false, error: `modes 全部无效——可用模式：${MODES.join("/")}` };
				const scope = args?.scope === "all" ? "all" : "session";
				const format = args?.format === "md" || args?.format === "html" ? args.format : "both";

				const store = await import("@dsh-external/dsh-redteam-results/store");
				const st = store.openStore(RESULTS_DB());
				const gateLogText = readGateLog(workspace);
				const indexText = readEvidenceIndex(workspace);
				const fileExists = (rel) => { const abs = safeUnderWorkspace(workspace, rel); return abs !== null && fs.existsSync(abs); };

				const boards = [];
				const targets = new Set();
				for (const mode of modes) {
					const findings = scope === "all" ? store.listFindingsAll(st, mode, { all: true }).rows : store.allFindings(st, sessionId, mode);
					for (const f of findings) if (f.target) targets.add(f.target);
					const blocked = boardBlocked(mode, findings.length, gateLogText);
					if (blocked) { boards.push({ mode, modeLabel: modeLabel(mode), total: findings.length, groups: [], blocked }); continue; }
					const items = findings.map((finding) => ({ finding, ...evidenceFlags(finding, { fileExists, indexText }) }));
					boards.push({ mode, modeLabel: modeLabel(mode), total: findings.length, groups: groupFindings(items) });
				}
				st.close();

				const input = {
					generatedAt: new Date().toISOString().replace("T", " ").slice(0, 19) + "Z",
					boardLine: `${scope === "all" ? "跨会话" : "本会话"}｜${boards.map((b) => `${b.modeLabel}(${b.blocked ? "未装配" : b.total})`).join(" + ")}`,
					targets: [...targets],
					authNote: "本报告仅供授权范围内的安全测试交付使用；标注「证据缺失」的条目以疑似口径呈现，交付前请逐条人工复核。",
					boards,
					broken: []
				};
				const reportsDir = path.join(workspace, "reports");
				fs.mkdirSync(reportsDir, { recursive: true });
				const written = [];
				let mdPath = "", htmlPath = "";
				if (format !== "html") {
					mdPath = path.join(reportsDir, "report.md");
					fs.writeFileSync(mdPath, renderMarkdown(input), "utf8");
					written.push(mdPath);
				}
				if (format !== "md") {
					htmlPath = path.join(reportsDir, "report.html");
					fs.writeFileSync(htmlPath, renderHtml(input), "utf8");
					written.push(htmlPath);
				}
				const assembled = boards.filter((b) => !b.blocked);
				const summary = `${scope === "all" ? "跨会话" : "本会话"}｜${assembled.map((b) => `${b.mode} ${b.total} 条`).join(" + ") || "零装配"}`;
				appendReportIndex(workspace, `${format !== "html" ? "reports/report.md" : ""}${format === "both" ? " / " : ""}${format !== "md" ? "reports/report.html" : ""}（${summary}）`);
				return {
					ok: true,
					boardLine: input.boardLine,
					written,
					brokenCount: input.broken.length,
					indexLogged: true,
					boards: boards.map((b) => ({ mode: b.mode, total: b.total, blocked: !!b.blocked }))
				};
			} catch (err) {
				return { ok: false, error: err?.message ?? String(err) };
			}
		}
	}));
}

export { apply, inject, name };
