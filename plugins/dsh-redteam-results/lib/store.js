// dsh-redteam-results store — SQLite 数据层（node:sqlite DatabaseSync，同步 API）。
//
// 单库 ~/.dsh/redteam-results/results.db：
//   findings 表以 (session_id, id) 为主键，所有读写恒带 session_id + mode 双键——
//   模式隔离由存储层强制（渗透成果物理上进不了代审的行，反之亦然）；
//   session_meta 表存会话级任务元数据（审计对象/渗透范围、版本、scope）。
// 测试注入 ":memory:"。

import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";

const SEVERITIES = ["critical", "high", "medium", "low"];
const STATUSES = ["pending", "code-reviewed", "verified", "false-positive", "fixed"];
/** 分模式状态子集：漏洞生命周期五态=发现型（渗透/代审/攻防/应急/云）；
 *  产物型模式用各自本体词——免杀=在验/过检/被检出、CTF=未解/卡点/已解、二进制=分析中/疑似/已定论。
 *  verified 语义通用（各模式的"验证类终态"），verifiedAt 落库逻辑不变。 */
const MODE_STATUSES = {
	default: STATUSES,
	/** redteam light 通用模式=台账板式：fixed 语义为「已路由」（路由是收口的替代路径，
	 *  非「已修复」终态）——无「先 verified」前置；code-reviewed 不在台账词表。 */
	redteam: ["pending", "verified", "false-positive", "fixed"],
	/** attack-defense=战果清单（assets 板式）：fixed=已交付（须先 verified）；code-reviewed 不在战果词表。 */
	"attack-defense": ["pending", "verified", "false-positive", "fixed"],
	/** cloud-security=攻击路径板式（cloudpath）：fixed=已修复（须先 verified）；code-reviewed 不在路径词表。 */
	"cloud-security": ["pending", "verified", "false-positive", "fixed"],
	"av-evasion": ["pending", "verified", "detected"],
	"ctf-solver": ["pending", "stuck", "verified"],
	"binary-analysis": ["pending", "suspect", "verified"]
};
const ALL_STATUSES = Array.from(new Set([].concat(...Object.values(MODE_STATUSES))));
const statusesOf = (mode) => MODE_STATUSES[mode] ?? STATUSES;
/** 证据等级四档（自高到低）：impact 影响已证（数据实际获取/业务动作实际达成）＞ confirmed 可复现（对照三件套齐）＞ partial 部分证据（工具输出/间接推断）＞ unknown 未知。 */
const EVIDENCE_LEVELS = ["impact", "confirmed", "partial", "unknown"];
const SOURCE_ORIGINS = ["manual", "scan-confirmed", "scan-false-positive"];
const DEFAULT_PAGE_SIZE = 10;
const MODES = ["redteam", "pentest", "code-audit", "binary-analysis", "attack-defense", "av-evasion", "incident-response", "cloud-security", "ctf-solver"];

const SCHEMA = `
CREATE TABLE IF NOT EXISTS findings (
	session_id TEXT NOT NULL,
	id         TEXT NOT NULL,
	seq        INTEGER NOT NULL,
	mode       TEXT NOT NULL,
	title      TEXT NOT NULL,
	severity   TEXT NOT NULL,
	status     TEXT NOT NULL,
	evidence_level TEXT NOT NULL,
	type       TEXT NOT NULL DEFAULT '',
	target     TEXT NOT NULL DEFAULT '',
	summary    TEXT NOT NULL DEFAULT '',
	description TEXT NOT NULL DEFAULT '',
	poc        TEXT NOT NULL DEFAULT '',
	chain      TEXT NOT NULL DEFAULT '',
	evidence   TEXT NOT NULL DEFAULT '',
	fix        TEXT NOT NULL DEFAULT '',
	verify_note TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	verified_at TEXT NOT NULL DEFAULT '',
	baseline   TEXT NOT NULL DEFAULT '',
	diff_evidence TEXT NOT NULL DEFAULT '',
	marker_echo TEXT NOT NULL DEFAULT '',
	impact     TEXT NOT NULL DEFAULT '',
	cvss       TEXT NOT NULL DEFAULT '',
	retest_note TEXT NOT NULL DEFAULT '',
	retest_at  TEXT NOT NULL DEFAULT '',
	request_pkt TEXT NOT NULL DEFAULT '',
	response_pkt TEXT NOT NULL DEFAULT '',
	snippet_entry TEXT NOT NULL DEFAULT '',
	snippet_sink TEXT NOT NULL DEFAULT '',
	chain_tracer TEXT NOT NULL DEFAULT '',
	chain_verdict TEXT NOT NULL DEFAULT '',
	cwe        TEXT NOT NULL DEFAULT '',
	patch      TEXT NOT NULL DEFAULT '',
	source_origin TEXT NOT NULL DEFAULT '',
	sample_hash TEXT NOT NULL DEFAULT '',
	family    TEXT NOT NULL DEFAULT '',
	packer    TEXT NOT NULL DEFAULT '',
	iocs      TEXT NOT NULL DEFAULT '',
	detection_rule TEXT NOT NULL DEFAULT '',
	timeline_at  TEXT NOT NULL DEFAULT '',
	entry       TEXT NOT NULL DEFAULT '',
	identity    TEXT NOT NULL DEFAULT '',
	permission  TEXT NOT NULL DEFAULT '',
	resource    TEXT NOT NULL DEFAULT '',
	audit_mode  TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (session_id, id)
);
CREATE INDEX IF NOT EXISTS idx_findings_session_mode ON findings(session_id, mode, seq);
CREATE TABLE IF NOT EXISTS counters (
	session_id TEXT NOT NULL,
	mode       TEXT NOT NULL,
	last_seq   INTEGER NOT NULL,
	PRIMARY KEY (session_id, mode)
);
CREATE TABLE IF NOT EXISTS session_meta (
	session_id TEXT NOT NULL PRIMARY KEY,
	target_label TEXT NOT NULL DEFAULT '',
	version    TEXT NOT NULL DEFAULT '',
	scope      TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS projects (
	id         TEXT NOT NULL PRIMARY KEY,
	name       TEXT NOT NULL,
	client     TEXT NOT NULL DEFAULT '',
	scope      TEXT NOT NULL DEFAULT '',
	targets    TEXT NOT NULL DEFAULT '',
	notes      TEXT NOT NULL DEFAULT '',
	status     TEXT NOT NULL DEFAULT 'active',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS project_sessions (
	session_id  TEXT NOT NULL PRIMARY KEY,
	project_id  TEXT NOT NULL,
	mode        TEXT NOT NULL DEFAULT '',
	note        TEXT NOT NULL DEFAULT '',
	attached_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_project_sessions_project ON project_sessions(project_id);
`;

const COLS = "session_id,id,seq,mode,title,severity,status,evidence_level,type,target,summary,description,poc,chain,evidence,fix,verify_note,created_at,updated_at,verified_at,baseline,diff_evidence,marker_echo,impact,cvss,retest_note,retest_at,request_pkt,response_pkt,snippet_entry,snippet_sink,chain_tracer,chain_verdict,cwe,patch,source_origin,sample_hash,family,packer,iocs,detection_rule,timeline_at,entry,identity,permission,resource,audit_mode";
const N_COLS = COLS.split(",").length;

/** 存量库新列（逐列 ALTER，已存在则忽略）。 */
const MIGRATION_COLUMNS = [
	"baseline", "diff_evidence", "marker_echo", "impact", "cvss", "retest_note", "retest_at",
	"request_pkt", "response_pkt", "snippet_entry", "snippet_sink", "chain_tracer", "chain_verdict",
	"cwe", "patch", "source_origin", "chain", "sample_hash", "family", "packer", "iocs", "detection_rule", "timeline_at",
	"entry", "identity", "permission", "resource"

	, "audit_mode"
];

/** 打开（或创建）库并预编译语句。dbPath 传 ":memory:" 供测试。 */
export function openStore(dbPath) {
	if (dbPath !== ":memory:") mkdirSync(dirname(dbPath), { recursive: true }); // node:sqlite 不建父目录
	const db = new DatabaseSync(dbPath);
	db.exec("PRAGMA journal_mode = WAL;");
	db.exec("PRAGMA busy_timeout = 5000;"); // 多进程（两个 dsh web）并发写不直接抛 SQLITE_BUSY
	db.exec(SCHEMA);
	for (const col of MIGRATION_COLUMNS) {
		try { db.exec(`ALTER TABLE findings ADD COLUMN ${col} TEXT NOT NULL DEFAULT ''`); } catch { /* 列已存在 */ }
	}
	// 旧库升级：counters 从既有 findings 初始化（INSERT OR IGNORE——已有计数不回退）
	db.exec("INSERT OR IGNORE INTO counters (session_id, mode, last_seq) SELECT session_id, mode, MAX(seq) FROM findings GROUP BY session_id, mode");
	return {
		dbPath,
		db,
		insert: db.prepare(`INSERT INTO findings (${COLS}) VALUES (${"?,".repeat(N_COLS - 1)}?)`),
		get: db.prepare(`SELECT ${COLS} FROM findings WHERE session_id = ? AND id = ?`),
		counterGet: db.prepare("SELECT last_seq AS n FROM counters WHERE session_id = ? AND mode = ?"),
		counterSet: db.prepare("INSERT INTO counters (session_id, mode, last_seq) VALUES (?, ?, ?) ON CONFLICT(session_id, mode) DO UPDATE SET last_seq = excluded.last_seq"),
		update: db.prepare(`UPDATE findings SET title=?, severity=?, status=?, evidence_level=?, type=?, target=?, summary=?, description=?, poc=?, chain=?, evidence=?, fix=?, verify_note=?, updated_at=?, verified_at=?, baseline=?, diff_evidence=?, marker_echo=?, impact=?, cvss=?, retest_note=?, retest_at=?, request_pkt=?, response_pkt=?, snippet_entry=?, snippet_sink=?, chain_tracer=?, chain_verdict=?, cwe=?, patch=?, source_origin=?, sample_hash=?, family=?, packer=?, iocs=?, detection_rule=?, timeline_at=?, entry=?, identity=?, permission=?, resource=?, audit_mode=? WHERE session_id=? AND id=?`),
		remove: db.prepare("DELETE FROM findings WHERE session_id = ? AND id = ?"),
		listAll: db.prepare(`SELECT ${COLS} FROM findings WHERE session_id = ? AND mode = ? ORDER BY seq DESC`),
		listAllAll: db.prepare(`SELECT ${COLS} FROM findings WHERE session_id = ? ORDER BY updated_at DESC, seq DESC`),
		listGlobal: db.prepare(`SELECT ${COLS} FROM findings ORDER BY updated_at DESC, seq DESC`),
		listGlobalMode: db.prepare(`SELECT ${COLS} FROM findings WHERE mode = ? ORDER BY updated_at DESC, seq DESC`),
		countsAll: db.prepare("SELECT mode, COUNT(*) AS n FROM findings GROUP BY mode"),
		counts: db.prepare("SELECT mode, COUNT(*) AS n FROM findings WHERE session_id = ? GROUP BY mode"),
		metaGet: db.prepare("SELECT target_label, version, scope, updated_at FROM session_meta WHERE session_id = ?"),
		metaSet: db.prepare("INSERT INTO session_meta (session_id, target_label, version, scope, updated_at) VALUES (?,?,?,?,?) ON CONFLICT(session_id) DO UPDATE SET target_label=excluded.target_label, version=excluded.version, scope=excluded.scope, updated_at=excluded.updated_at"),
		close: () => { try { db.close(); } catch { /* 已关闭 */ } }
	};
}

const nowIso = () => new Date().toISOString();
const cleanEnum = (v, allowed, fallback) => (allowed.includes(v) ? v : fallback);
const cleanText = (v, max = 20000) => {
	const s = typeof v === "string" ? v.trim() : "";
	return s.length > max ? s.slice(0, max) : s;
};

/** 追加的可选富字段（camelCase → 列名映射）。 */
const EXTRA_FIELDS = ["baseline", "diffEvidence", "markerEcho", "impact", "cvss", "retestNote", "retestAt", "requestPkt", "responsePkt", "snippetEntry", "snippetSink", "chainTracer", "chainVerdict", "cwe", "patch", "sampleHash", "family", "packer", "iocs", "detectionRule", "timelineAt", "entry", "identity", "permission", "resource", "auditMode"];
const COL_OF = {
	baseline: "baseline", diffEvidence: "diff_evidence", markerEcho: "marker_echo", impact: "impact",
	cvss: "cvss", retestNote: "retest_note", retestAt: "retest_at", requestPkt: "request_pkt",
	responsePkt: "response_pkt", snippetEntry: "snippet_entry", snippetSink: "snippet_sink",
	chainTracer: "chain_tracer", chainVerdict: "chain_verdict", cwe: "cwe", patch: "patch",
	sampleHash: "sample_hash", family: "family", packer: "packer", iocs: "iocs", detectionRule: "detection_rule",
	timelineAt: "timeline_at", entry: "entry", identity: "identity", permission: "permission", resource: "resource", auditMode: "audit_mode"
};

function rowToFinding(row) {
	const f = {
		id: row.id, seq: row.seq, mode: row.mode,
		title: row.title, severity: row.severity, status: row.status, evidenceLevel: row.evidence_level,
		type: row.type, target: row.target, summary: row.summary, description: row.description,
		poc: row.poc, chain: row.chain, evidence: row.evidence, fix: row.fix, verifyNote: row.verify_note,
		createdAt: row.created_at, updatedAt: row.updated_at, verifiedAt: row.verified_at,
		sourceOrigin: row.source_origin || "manual"
	};
	for (const k of EXTRA_FIELDS) f[k] = row[COL_OF[k]] ?? "";
	return f;
}

/** 登记一条 finding（会话内 mode 维度自增序号；mode 由宿主从会话推导，调用方不可指定他模式）。
 *  序号走 counters 独立计数器（永不复用——删除末尾行后新登记不回收 id，报告引用 finding id 不漂移）。 */
export function registerFinding(store, sessionId, mode, input) {
	const seq = (store.counterGet.get(sessionId, mode)?.n ?? 0) + 1;
	store.counterSet.run(sessionId, mode, seq);
	const id = `${mode}-${seq}`;
	const now = nowIso();
	// 状态词表按模式取（产物型=各自本体词）——与 update/mark 同源。
	const status = cleanEnum(input.status, statusesOf(mode), "pending");
	// 漏洞生命周期模式：fixed=已修复终态，不可在登记时直接写入（先登记、验证成立后经 update 流转）；
	// redteam 台账语义 fixed=已路由——登记即已路由的任务合法。
	if (mode !== "redteam" && status === "fixed") throw new Error("fixed 不可在登记时直接写入——先登记（pending/verified），经 update 流转标记 fixed（渗透/代审=已修复（修复复测不成功）；攻防=已交付；应急=已处置）");
	const f = {
		id, seq, mode,
		title: cleanText(input.title, 200) || "未命名发现",
		severity: cleanEnum(input.severity, SEVERITIES, "medium"),
		status,
		evidenceLevel: cleanEnum(input.evidenceLevel, EVIDENCE_LEVELS, "unknown"),
		type: cleanText(input.type, 60),
		target: cleanText(input.target, 500),
		summary: cleanText(input.summary, 300),
		description: cleanText(input.description),
		poc: cleanText(input.poc),
		chain: cleanText(input.chain),
		evidence: cleanText(input.evidence),
		fix: cleanText(input.fix),
		verifyNote: "",
		createdAt: now, updatedAt: now, verifiedAt: "",
		sourceOrigin: cleanEnum(input.sourceOrigin, SOURCE_ORIGINS, "manual")
	};
	for (const k of EXTRA_FIELDS) f[k] = cleanText(input[k]);
	if (mode === "code-audit") f.auditMode = ["static", "dynamic"].includes(f.auditMode) ? f.auditMode : ""; // 枚举清洗：错值清空（Web 通道无 schema 闸）
	store.insert.run(
		sessionId, f.id, f.seq, mode, f.title, f.severity, f.status, f.evidenceLevel, f.type, f.target, f.summary,
		f.description, f.poc, f.chain, f.evidence, f.fix, f.verifyNote, f.createdAt, f.updatedAt, f.verifiedAt,
		f.baseline, f.diffEvidence, f.markerEcho, f.impact, f.cvss, f.retestNote, f.retestAt, f.requestPkt,
		f.responsePkt, f.snippetEntry, f.snippetSink, f.chainTracer, f.chainVerdict, f.cwe, f.patch, f.sourceOrigin,
		f.sampleHash, f.family, f.packer, f.iocs, f.detectionRule, f.timelineAt, f.entry, f.identity, f.permission, f.resource, f.auditMode
	);
	return f;
}

/** 按 (sessionId, mode, id) 更新——跨模式 id 一律 undefined（隔离由存储层强制）。 */
export function updateFinding(store, sessionId, mode, id, patch = {}) {
	const row = store.get.get(sessionId, id);
	if (row === undefined || row.mode !== mode) return undefined;
	const prev = rowToFinding(row);
	const statusSet = statusesOf(mode);
	// fixed 只接受"此前已验证真实存在"的流转：先 verified、修复后复测不成功才可标记——
	// 仅漏洞生命周期模式适用；redteam 台账语义 fixed=已路由（收口的替代路径），无此前置。
	if (mode !== "redteam" && statusSet.includes("fixed") && cleanEnum(patch.status, statusSet, prev.status) === "fixed" && prev.status !== "verified") {
		throw new Error("fixed 仅可用于此前已验证（verified）真实存在的 finding——先验证成立再流转标记（渗透/代审=已修复（修复复测不成功）；攻防=已交付；应急=已处置）");
	}
	const next = {
		title: cleanText(patch.title, 200) || prev.title,
		severity: cleanEnum(patch.severity, SEVERITIES, prev.severity),
		status: cleanEnum(patch.status, statusSet, prev.status),
		evidenceLevel: cleanEnum(patch.evidenceLevel, EVIDENCE_LEVELS, prev.evidenceLevel),
		type: patch.type !== undefined ? cleanText(patch.type, 60) : prev.type,
		target: patch.target !== undefined ? cleanText(patch.target, 500) : prev.target,
		summary: patch.summary !== undefined ? cleanText(patch.summary, 300) : prev.summary,
		description: patch.description !== undefined ? cleanText(patch.description) : prev.description,
		poc: patch.poc !== undefined ? cleanText(patch.poc) : prev.poc,
		chain: patch.chain !== undefined ? cleanText(patch.chain) : prev.chain,
		evidence: patch.evidence !== undefined ? cleanText(patch.evidence) : prev.evidence,
		fix: patch.fix !== undefined ? cleanText(patch.fix) : prev.fix,
		verifyNote: patch.verifyNote !== undefined ? cleanText(patch.verifyNote) : prev.verifyNote,
		updatedAt: nowIso(),
		verifiedAt: prev.status !== "verified" && cleanEnum(patch.status, statusSet, prev.status) === "verified" ? nowIso() : prev.verifiedAt,
		sourceOrigin: cleanEnum(patch.sourceOrigin, SOURCE_ORIGINS, prev.sourceOrigin)
	};
	for (const k of EXTRA_FIELDS) next[k] = patch[k] !== undefined ? cleanText(patch[k]) : prev[k];
	if (mode === "code-audit") next.auditMode = ["static", "dynamic"].includes(next.auditMode) ? next.auditMode : "";
	store.update.run(
		next.title, next.severity, next.status, next.evidenceLevel, next.type, next.target, next.summary,
		next.description, next.poc, next.chain, next.evidence, next.fix, next.verifyNote, next.updatedAt, next.verifiedAt,
		next.baseline, next.diffEvidence, next.markerEcho, next.impact, next.cvss, next.retestNote, next.retestAt,
		next.requestPkt, next.responsePkt, next.snippetEntry, next.snippetSink, next.chainTracer, next.chainVerdict,
		next.cwe, next.patch, next.sourceOrigin, next.sampleHash, next.family, next.packer, next.iocs, next.detectionRule, next.timelineAt,
		next.entry, next.identity, next.permission, next.resource, next.auditMode, sessionId, id
	);
	return { ...prev, ...next };
}

/** 按 (sessionId, id) 删除（行不存在则无操作）。 */
export function removeFinding(store, sessionId, id) {
	store.remove.run(sessionId, id);
}

export function getFinding(store, sessionId, id) {
	const row = store.get.get(sessionId, id);
	return row === undefined ? undefined : rowToFinding(row);
}

export function allFindings(store, sessionId, mode) {
	return store.listAll.all(sessionId, mode).map(rowToFinding);
}

export function listFindings(store, sessionId, mode, { page = 1, pageSize = DEFAULT_PAGE_SIZE, severity = "", status = "", q = "" } = {}) {
	const needle = String(q ?? "").trim().toLowerCase();
	const rows = allFindings(store, sessionId, mode)
		.filter((f) => (severity ? f.severity === severity : true))
		.filter((f) => (status ? f.status === status : true))
		.filter((f) => (needle ? `${f.title} ${f.summary} ${f.target} ${f.type} ${f.cwe}`.toLowerCase().includes(needle) : true));
	const size = Math.max(1, Math.min(100, Number(pageSize) || DEFAULT_PAGE_SIZE));
	const total = rows.length;
	const pages = Math.max(1, Math.ceil(total / size));
	const current = Math.min(pages, Math.max(1, Number(page) || 1));
	return { rows: rows.slice((current - 1) * size, current * size), total, page: current, pageSize: size, pages };
}

/** 分组键（模式化）：binary-analysis 按关联样本聚合（sampleHash 为键——同一样本的产物归一组；
 *  未填 sampleHash 回落按 target 归组兼容旧行为）；cloud-security 按路径类型聚合（type 为键——
 *  与分组标签「按路径类型分组」一致；未填回落 target）；ctf-solver 按题目模块聚合（type 为键——
 *  与「按模块分组」标签一致；未填归「未分类」）；其余模式按 target。 */
const groupKeyOf = (mode, f) => mode === "binary-analysis"
	? (f.sampleHash ? f.sampleHash.slice(0, 16) : (f.target || "（未填）"))
	: mode === "cloud-security" || mode === "ctf-solver"
	? (f.type || "（未分类）")
	: (f.target || "（未填）");

/** 按目标/位置分组（渗透=资产分组，代审=文件分组共用；binary=按样本哈希分组）。 */
export function groupByTarget(store, sessionId, mode, { severity = "", status = "", q = "" } = {}) {
	const needle = String(q ?? "").trim().toLowerCase();
	const rows = allFindings(store, sessionId, mode)
		.filter((f) => (severity ? f.severity === severity : true))
		.filter((f) => (status ? f.status === status : true))
		.filter((f) => (needle ? `${f.title} ${f.summary} ${f.target} ${f.type} ${f.cwe}`.toLowerCase().includes(needle) : true));
	const groups = new Map();
	for (const f of rows) {
		const key = groupKeyOf(mode, f);
		if (!groups.has(key)) groups.set(key, []);
		groups.get(key).push(f);
	}
	return [...groups.entries()].map(([target, items]) => ({ target, count: items.length, items }));
}

/** 统计内核（会话版与全局版共用）：四档严重度、状态分布（词表按模式取，跨模式聚合取并集）、类型 top、CWE/来源/目标/家族/壳分布。 */
function statsOf(all, mode = "") {
	const bySeverity = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
	const byStatus = Object.fromEntries((mode ? statusesOf(mode) : ALL_STATUSES).map((s) => [s, 0]));
	const byEvidence = Object.fromEntries(EVIDENCE_LEVELS.map((s) => [s, 0]));
	const typeMap = new Map();
	const cweMap = new Map();
	const sourceMap = new Map();
	const auditModeMap = new Map();
	const familyMap = new Map();
	const packerMap = new Map();
	const targetMap = new Map();
	let lastAt = "";
	for (const f of all) {
		bySeverity[f.severity] += 1;
		byStatus[f.status] = (byStatus[f.status] ?? 0) + 1;
		byEvidence[f.evidenceLevel] += 1;
		typeMap.set(f.type || "未分类", (typeMap.get(f.type || "未分类") ?? 0) + 1);
		if (f.cwe) cweMap.set(f.cwe, (cweMap.get(f.cwe) ?? 0) + 1);
		if (f.family) familyMap.set(f.family, (familyMap.get(f.family) ?? 0) + 1);
		if (f.packer) packerMap.set(f.packer, (packerMap.get(f.packer) ?? 0) + 1);
		sourceMap.set(f.sourceOrigin || "manual", (sourceMap.get(f.sourceOrigin || "manual") ?? 0) + 1);
		if (f.auditMode) auditModeMap.set(f.auditMode, (auditModeMap.get(f.auditMode) ?? 0) + 1);
		targetMap.set(f.target || "（未填）", (targetMap.get(f.target || "（未填）") ?? 0) + 1);
		if (f.updatedAt > lastAt) lastAt = f.updatedAt;
	}
	const top = (m, n) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n).map(([key, count]) => ({ key, count }));
	return {
		total: all.length,
		bySeverity,
		byStatus,
		byEvidence,
		byType: top(typeMap, 8).map(({ key, count }) => ({ type: key, count })),
		byCwe: top(cweMap, 8).map(({ key, count }) => ({ cwe: key, count })),
		bySource: top(sourceMap, 4).map(({ key, count }) => ({ source: key, count })),
		byAuditMode: top(auditModeMap, 2).map(({ key, count }) => ({ auditMode: key, count })),
		byTarget: top(targetMap, 8).map(({ key, count }) => ({ target: key, count })),
		byFamily: top(familyMap, 8).map(({ key, count }) => ({ family: key, count })),
		byPacker: top(packerMap, 6).map(({ key, count }) => ({ packer: key, count })),
		lastAt
	};
}

/** 会话内统计（原语义保留；状态词表按模式取）。 */
export function computeStats(store, sessionId, mode) {
	return statsOf(allFindings(store, sessionId, mode), mode);
}

/** 跨会话统计：按登记时间（created_at）范围过滤后的全模式数据聚合。 */
export function computeStatsAll(store, mode, { from = "", to = "" } = {}) {
	const rows = store.listGlobalMode.all(mode)
		.filter((row) => (from === "" || row.created_at >= from) && (to === "" || row.created_at <= to));
	return statsOf(rows, mode);
}

/** 跨会话模式计数（侧栏总数，全时域）。 */
export function modeCountsAll(store) {
	const out = Object.fromEntries(MODES.map((m) => [m, 0]));
	for (const row of store.countsAll.all()) if (out[row.mode] !== undefined) out[row.mode] = row.n;
	return out;
}

/** 跨会话清单：按 mode 全表 + 筛选（severity/status/q）+ created_at 范围 + 分页；行带 sessionId。 */
export function listFindingsAll(store, mode, { page = 1, pageSize = DEFAULT_PAGE_SIZE, severity = "", status = "", q = "", from = "", to = "", all = false } = {}) {
	const needle = String(q ?? "").trim().toLowerCase();
	const rows = store.listGlobalMode.all(mode)
		.map((row) => ({ ...rowToFinding(row), sessionId: row.session_id }))
		.filter((f) => (severity ? f.severity === severity : true))
		.filter((f) => (status ? f.status === status : true))
		.filter((f) => (from === "" || f.createdAt >= from))
		.filter((f) => (to === "" || f.createdAt <= to))
		.filter((f) => (needle ? `${f.title} ${f.summary} ${f.target} ${f.type} ${f.cwe}`.toLowerCase().includes(needle) : true));
	if (all) return { rows, total: rows.length, page: 1, pageSize: rows.length, pages: 1 }; // 内部全量路径（分组/导出）——不受分页钳制
	const size = Math.max(1, Math.min(100, Number(pageSize) || DEFAULT_PAGE_SIZE));
	const total = rows.length;
	const pages = Math.max(1, Math.ceil(total / size));
	const current = Math.min(pages, Math.max(1, Number(page) || 1));
	return { rows: rows.slice((current - 1) * size, current * size), total, page: current, pageSize: size, pages };
}

/** 跨会话按目标分组（平铺分组视图共享；binary=按样本哈希跨会话聚合同一样本产物）。 */
export function groupByTargetAll(store, mode, { severity = "", status = "", q = "", from = "", to = "" } = {}) {
	const list = listFindingsAll(store, mode, { severity, status, q, from, to, all: true });
	const groups = new Map();
	for (const f of list.rows) {
		const key = groupKeyOf(mode, f);
		if (!groups.has(key)) groups.set(key, []);
		groups.get(key).push(f);
	}
	return [...groups.entries()].map(([target, items]) => ({ target, count: items.length, items }));
}


/** 大屏聚合：全会话跨模式——模式/状态/等级/证据分布 + 最近流水（全部模式倒序）。 */
export function ledgerOverview(store, sessionId) {
	const rows = store.listAllAll ? store.listAllAll.all(sessionId) : [];
	const byMode = Object.fromEntries(MODES.map((m) => [m, 0]));
	const byStatus = Object.fromEntries(ALL_STATUSES.map((s) => [s, 0])); // 跨模式聚合：词表取并集（含产物型 detected/stuck/suspect）
	const bySeverity = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
	const byEvidence = Object.fromEntries(EVIDENCE_LEVELS.map((s) => [s, 0]));
	let lastAt = "";
	for (const row of rows) {
		if (byMode[row.mode] !== undefined) byMode[row.mode] += 1;
		byStatus[row.status] = (byStatus[row.status] ?? 0) + 1;
		if (bySeverity[row.severity] !== undefined) bySeverity[row.severity] += 1;
		if (byEvidence[row.evidence_level] !== undefined) byEvidence[row.evidence_level] += 1;
		if (row.updated_at > lastAt) lastAt = row.updated_at;
	}
	const recent = rows.slice(0, 120).map(rowToFinding);
	return { total: rows.length, byMode, byStatus, bySeverity, byEvidence, recent, lastAt };
}

/** 全局作战大屏聚合：跨会话（全部安全模式），按登记时间（created_at）过滤范围。
 * from/to 为 ISO 字符串（闭区间，空串=该侧不限）；recent 每条带 sessionId 供跨会话定位。 */
export function ledgerOverviewAll(store, { from = "", to = "" } = {}) {
	const rows = store.listGlobal.all();
	const inRange = (row) => (from === "" || row.created_at >= from) && (to === "" || row.created_at <= to);
	const byMode = Object.fromEntries(MODES.map((m) => [m, 0]));
	const byStatus = Object.fromEntries(ALL_STATUSES.map((s) => [s, 0])); // 跨模式聚合：词表取并集（含产物型 detected/stuck/suspect）
	const bySeverity = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
	const byEvidence = Object.fromEntries(EVIDENCE_LEVELS.map((s) => [s, 0]));
	const sessions = new Set();
	let lastAt = "";
	let total = 0;
	for (const row of rows) {
		if (!inRange(row)) continue;
		total += 1;
		sessions.add(row.session_id);
		if (byMode[row.mode] !== undefined) byMode[row.mode] += 1;
		byStatus[row.status] = (byStatus[row.status] ?? 0) + 1;
		if (bySeverity[row.severity] !== undefined) bySeverity[row.severity] += 1;
		if (byEvidence[row.evidence_level] !== undefined) byEvidence[row.evidence_level] += 1;
		if (row.updated_at > lastAt) lastAt = row.updated_at;
	}
	const recent = rows.filter(inRange).slice(0, 120).map((row) => ({ ...rowToFinding(row), sessionId: row.session_id }));
	return { total, sessions: sessions.size, byMode, byStatus, bySeverity, byEvidence, recent, lastAt, range: { from, to } };
}

export function modeCounts(store, sessionId) {
	const out = Object.fromEntries(MODES.map((m) => [m, 0]));
	for (const row of store.counts.all(sessionId)) if (out[row.mode] !== undefined) out[row.mode] = row.n;
	return out;
}

/** 会话任务元数据（审计对象/渗透范围、版本/commit、scope）。 */
export function getMeta(store, sessionId) {
	const row = store.metaGet.get(sessionId);
	return row === undefined ? { targetLabel: "", version: "", scope: "" } : { targetLabel: row.target_label, version: row.version, scope: row.scope };
}

export function setMeta(store, sessionId, { targetLabel = "", version = "", scope = "" } = {}) {
	store.metaSet.run(sessionId, cleanText(targetLabel, 200), cleanText(version, 120), cleanText(scope, 500), nowIso());
	return getMeta(store, sessionId);
}


//#region 项目层 engagement 档案（项目 × 多会话跨模式聚合）

const PROJECT_STATUSES = ["active", "paused", "closed"];

function projectOfRow(r) {
	return { id: r.id, name: r.name, client: r.client, scope: r.scope, targets: r.targets, notes: r.notes, status: r.status, createdAt: r.created_at, updatedAt: r.updated_at };
}

/** 项目清单（按更新时间倒序）：带会话数与跨会话成果数。 */
export function listProjects(store) {
	const rows = store.db.prepare(
		"SELECT p.*, " +
		"(SELECT COUNT(*) FROM project_sessions ps WHERE ps.project_id = p.id) AS session_count, " +
		"(SELECT COUNT(*) FROM findings f JOIN project_sessions ps ON ps.session_id = f.session_id WHERE ps.project_id = p.id) AS finding_count " +
		"FROM projects p ORDER BY p.updated_at DESC, p.created_at DESC"
	).all();
	return rows.map((r) => ({ ...projectOfRow(r), sessionCount: Number(r.session_count || 0), findingCount: Number(r.finding_count || 0) }));
}

export function getProject(store, id) {
	const r = store.db.prepare("SELECT * FROM projects WHERE id = ?").get(String(id ?? ""));
	return r === undefined ? undefined : projectOfRow(r);
}

/** 新建（无 id）或更新（带已存在 id）项目档案。 */
export function saveProject(store, { id, name, client, scope, targets, notes, status } = {}) {
	const rowId = cleanText(id, 64);
	const existing = rowId ? store.db.prepare("SELECT * FROM projects WHERE id = ?").get(rowId) : undefined;
	if (rowId && !existing) throw new Error(`项目不存在：${rowId}`);
	const prev = existing ? projectOfRow(existing) : undefined;
	const nm = cleanText(name, 120) || prev?.name || "";
	if (!nm) throw new Error("项目名称必填");
	const pid = prev ? prev.id : `pj-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
	const now = nowIso();
	const st = cleanEnum(status, PROJECT_STATUSES, prev?.status || "active");
	const vals = {
		name: nm,
		client: client !== undefined ? cleanText(client, 120) : (prev?.client ?? ""),
		scope: scope !== undefined ? cleanText(scope, 1000) : (prev?.scope ?? ""),
		targets: targets !== undefined ? cleanText(targets, 1000) : (prev?.targets ?? ""),
		notes: notes !== undefined ? cleanText(notes, 4000) : (prev?.notes ?? ""),
		status: st
	};
	if (prev) {
		store.db.prepare("UPDATE projects SET name=?, client=?, scope=?, targets=?, notes=?, status=?, updated_at=? WHERE id=?")
			.run(vals.name, vals.client, vals.scope, vals.targets, vals.notes, vals.status, now, pid);
	} else {
		store.db.prepare("INSERT INTO projects (id, name, client, scope, targets, notes, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)")
			.run(pid, vals.name, vals.client, vals.scope, vals.targets, vals.notes, vals.status, now, now);
	}
	return { project: getProject(store, pid), created: !prev };
}

/** 删除项目档案（仅解除会话挂接；会话与 findings 保留原样）。 */
export function removeProject(store, id) {
	const pid = String(id ?? "");
	const r = store.db.prepare("DELETE FROM projects WHERE id = ?").run(pid);
	if (r.changes === 0) throw new Error(`项目不存在：${id}`);
	store.db.prepare("DELETE FROM project_sessions WHERE project_id = ?").run(pid);
	return { removed: pid };
}

/** 会话挂入项目（一会话只属一项目：已在它项目则迁移并回报 movedFrom）。 */
export function attachSession(store, projectId, sessionId, { mode = "", note = "" } = {}) {
	const pid = String(projectId ?? "");
	const sid = String(sessionId ?? "");
	if (!pid) throw new Error("projectId required");
	if (!sid) throw new Error("sessionId required");
	if (!getProject(store, pid)) throw new Error(`项目不存在：${pid}`);
	const prev = store.db.prepare("SELECT project_id FROM project_sessions WHERE session_id = ?").get(sid);
	const movedFrom = prev && prev.project_id !== pid ? prev.project_id : "";
	const now = nowIso();
	store.db.prepare(
		"INSERT INTO project_sessions (session_id, project_id, mode, note, attached_at) VALUES (?, ?, ?, ?, ?)\n" +
		"ON CONFLICT(session_id) DO UPDATE SET project_id=excluded.project_id, mode=excluded.mode, note=excluded.note, attached_at=excluded.attached_at"
	).run(sid, pid, cleanText(mode, 40), cleanText(note, 200), now);
	store.db.prepare("UPDATE projects SET updated_at = ? WHERE id = ?").run(now, pid);
	if (movedFrom) store.db.prepare("UPDATE projects SET updated_at = ? WHERE id = ?").run(now, movedFrom);
	return { ok: true, projectId: pid, sessionId: sid, movedFrom };
}

/** 解除会话挂接（幂等）：带 projectId 时校验归属一致才解绑。 */
export function detachSession(store, sessionId, projectId) {
	const sid = String(sessionId ?? "");
	const pid = projectId !== undefined ? String(projectId ?? "") : "";
	const cur = store.db.prepare("SELECT project_id FROM project_sessions WHERE session_id = ?").get(sid);
	if (cur && (!pid || cur.project_id === pid)) {
		store.db.prepare("DELETE FROM project_sessions WHERE session_id = ?").run(sid);
		store.db.prepare("UPDATE projects SET updated_at = ? WHERE id = ?").run(nowIso(), cur.project_id);
		return { detached: true, projectId: cur.project_id };
	}
	return { detached: false };
}

/** 会话当前归属项目（未挂接返回 undefined）。 */
export function getProjectBySession(store, sessionId) {
	const r = store.db.prepare(
		"SELECT p.* FROM projects p JOIN project_sessions ps ON ps.project_id = p.id WHERE ps.session_id = ?"
	).get(String(sessionId ?? ""));
	return r === undefined ? undefined : projectOfRow(r);
}

/** 项目下会话清单（带会话 meta：目标/版本/范围）。 */
export function listProjectSessions(store, projectId) {
	const rows = store.db.prepare("SELECT session_id, project_id, mode, note, attached_at FROM project_sessions WHERE project_id = ? ORDER BY attached_at").all(String(projectId ?? ""));
	return rows.map((r) => ({
		sessionId: r.session_id, projectId: r.project_id, mode: r.mode, note: r.note, attachedAt: r.attached_at,
		meta: getMeta(store, r.session_id)
	}));
}

/** 项目跨会话成果全集（join project_sessions；过滤/分页口径同 listFindingsAll）。 */
export function listProjectFindings(store, projectId, { page = 1, pageSize = DEFAULT_PAGE_SIZE, mode = "", severity = "", status = "", q = "", from = "", to = "", all = false } = {}) {
	const cols = COLS.split(",").map((c) => `f.${c}`).join(",");
	const raw = store.db.prepare(
		`SELECT ${cols} FROM findings f JOIN project_sessions ps ON ps.session_id = f.session_id WHERE ps.project_id = ? ORDER BY f.updated_at DESC, f.seq DESC`
	).all(String(projectId ?? ""));
	const needle = String(q ?? "").trim().toLowerCase();
	const rows = raw.map((row) => ({ ...rowToFinding(row), sessionId: row.session_id }))
		.filter((f) => (mode ? f.mode === mode : true))
		.filter((f) => (severity ? f.severity === severity : true))
		.filter((f) => (status ? f.status === status : true))
		.filter((f) => (from === "" || f.createdAt >= from))
		.filter((f) => (to === "" || f.createdAt <= to))
		.filter((f) => (needle ? `${f.title} ${f.summary} ${f.target} ${f.type} ${f.cwe}`.toLowerCase().includes(needle) : true));
	if (all) return { rows, total: rows.length, page: 1, pageSize: rows.length, pages: 1 };
	const size = Math.max(1, Math.min(100, Number(pageSize) || DEFAULT_PAGE_SIZE));
	const total = rows.length;
	const pages = Math.max(1, Math.ceil(total / size));
	const current = Math.min(pages, Math.max(1, Number(page) || 1));
	return { rows: rows.slice((current - 1) * size, current * size), total, page: current, pageSize: size, pages };
}

/** 项目聚合总览：会话数 + 跨模式统计（bySeverity/byStatus/byEvidence/byType/byTarget/byMode）。 */
export function projectOverview(store, projectId) {
	const raw = store.db.prepare(
		`SELECT ${COLS.split(",").map((c) => `f.${c}`).join(",")} FROM findings f JOIN project_sessions ps ON ps.session_id = f.session_id WHERE ps.project_id = ?`
	).all(String(projectId ?? ""));
	const findings = raw.map(rowToFinding);
	const stats = statsOf(findings, "");
	const byMode = Object.fromEntries(MODES.map((m) => [m, 0]));
	for (const f of findings) if (byMode[f.mode] !== undefined) byMode[f.mode] += 1;
	const sessionCount = Number(store.db.prepare("SELECT COUNT(*) AS n FROM project_sessions WHERE project_id = ?").get(String(projectId ?? "")).n || 0);
	return { ...stats, byMode, sessionCount };
}

//#endregion

export { SEVERITIES, STATUSES, MODE_STATUSES, ALL_STATUSES, EVIDENCE_LEVELS, SOURCE_ORIGINS, MODES, PROJECT_STATUSES, statusesOf };
