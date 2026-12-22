// deploy --doctor：零依赖离线自检。清单兼容范围 / 构建产物新鲜度 / 插件入口 /
// 预设链接与 profile 登记 / 已装 dsh 版本兼容 / AGENTS.security.md，全程只读。
// 纯检查函数全部导出供 tests/doctor.test.mjs 直接覆盖；CLI 分发见 deploy.mjs --doctor。
import fs from "node:fs";
import path from "node:path";

// 兼容矩阵锚点：显式列出 dsh 0.3.0 事故后需要保证的三代宿主。严格判定 =
// 宿主默认 semver 行为（预发布只命中同元组比较器）；宽松判定 = includePrerelease:true
// （app-boot 的行为）。严格不过、宽松才过的范围写法（* / >= 交叉元组）就是事故类。
export const KNOWN_HOST_VERSIONS = ["0.2.1-rc.3", "0.2.2-rc.5", "0.3.0-rc.2"];

// 与 deploy.mjs PLUGINS 保持一致（hostPlane: true 的 16 个）+ 根 bundle。
// doctor 独立成文件，复制清单换取零依赖（改插件清单时两处需同步）。
export const HOST_PLUGINS = [
	"dsh-stage-gate", "dsh-attack-atlas", "dsh-session-pulse", "dsh-mcp-studio",
	"dsh-product-subagents", "dsh-route-boost", "dsh-campaign-memory",
	"dsh-refusal-guard", "dsh-sec-enforce", "dsh-redteam-results", "dsh-hunter",
	"dsh-mode-group", "dsh-webshell-mgr", "dsh-auto-advance", "dsh-trace-vault",
	"dsh-report-assembler"
];

function existsAny(p) { try { fs.lstatSync(p); return true; } catch { return false; } }

function parseVersion(input) {
	if (typeof input !== "string") return null;
	const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/.exec(input.trim());
	if (!m) return null;
	return {
		major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]),
		prerelease: m[4] ? m[4].split(".") : null
	};
}

function comparePrerelease(a, b) {
	if (a === null && b === null) return 0;
	if (a === null) return 1;
	if (b === null) return -1;
	for (let i = 0; i < Math.max(a.length, b.length); i++) {
		const x = a[i], y = b[i];
		if (x === undefined) return -1;
		if (y === undefined) return 1;
		const xn = /^\d+$/.test(x), yn = /^\d+$/.test(y);
		if (xn && yn) { const d = Number(x) - Number(y); if (d !== 0) return d < 0 ? -1 : 1; }
		else if (xn) return -1;
		else if (yn) return 1;
		else if (x !== y) return x < y ? -1 : 1;
	}
	return 0;
}

function compareVersions(a, b) {
	for (const k of ["major", "minor", "patch"]) {
		if (a[k] !== b[k]) return a[k] < b[k] ? -1 : 1;
	}
	return comparePrerelease(a.prerelease, b.prerelease);
}

function sameTuple(version, base) {
	return version.major === base.major && version.minor === base.minor && version.patch === base.patch;
}

// 单个比较器的判定。严格语义 = semver 默认（预发布版本仅命中带预发布且同元组的
// 比较器）；宽松语义 = includePrerelease:true（预发布按版本序参与比较）。
// 返回 { strict, loose }；写法无法识别返回 null（交由调用方降级为 WARN）。
function satisfiesComparator(version, alt, loose) {
	if (alt === "*") return { strict: !version.prerelease, loose: true };
	let body = alt, kind = "gte";
	if (alt.startsWith("^")) { body = alt.slice(1); kind = "caret"; }
	else if (alt.startsWith(">=")) { body = alt.slice(2); kind = "gte"; }
	else if (/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(alt)) { kind = "exact"; }
	else return null;
	const base = parseVersion(body);
	if (!base) return null;
	const cmp = compareVersions(version, base);
	if (kind === "exact") return { strict: cmp === 0, loose: cmp === 0 };
	if (cmp < 0) return { strict: false, loose: false };
	if (kind === "caret") {
		// caret 上界：>0.x 钉主版本；0.x.y 钉次版本；0.0.z 钉补丁版本
		if (base.major > 0) { if (version.major !== base.major) return { strict: false, loose: false }; }
		else if (base.minor > 0) { if (version.major !== 0 || version.minor !== base.minor) return { strict: false, loose: false }; }
		else if (version.major !== 0 || version.minor !== 0 || version.patch !== base.patch) return { strict: false, loose: false };
	}
	if (!loose && version.prerelease) {
		// 严格语义：预发布必须命中「同元组且带预发布」的比较器
		if (!base.prerelease || !sameTuple(version, base)) return { strict: false, loose: true };
	}
	return { strict: true, loose: true };
}

// 简化 semver：仅支持合集清单实际用到的写法子集（^x.y.z-rc.n / >=x.y.z-rc.n /
// 精确版本 / *，以及 || 分隔的 OR 列表）。返回 { strictOk, looseOk }；
// 含无法识别的写法返回 null。
export function semverMiniSatisfies(version, range) {
	const v = parseVersion(version);
	if (!v) return null;
	const alts = String(range).split("||").map((s) => s.trim()).filter(Boolean);
	if (alts.length === 0) return null;
	let strictOk = false, looseOk = false;
	for (const alt of alts) {
		const r = satisfiesComparator(v, alt, false);
		const l = satisfiesComparator(v, alt, true);
		if (!r || !l) return null;
		if (r.strict) strictOk = true;
		if (l.loose) looseOk = true;
	}
	return { strictOk, looseOk };
}

// manifest 声明优先级与宿主 evaluatePluginCompatibility 一致：engines.dsh 优先，
// 否则回退 @deepseek-ai/dsh / @deepseek-ai/dsh-* 的 peer。
function compatibilityRange(pkg) {
	const engines = pkg.engines?.dsh;
	if (typeof engines === "string" && engines.trim()) return { source: "engines.dsh", ranges: [engines.trim()] };
	const ranges = [];
	for (const [name, range] of Object.entries(pkg.peerDependencies ?? {})) {
		if ((name === "@deepseek-ai/dsh" || name.startsWith("@deepseek-ai/dsh-")) && typeof range === "string" && range.trim()) {
			ranges.push(range.trim());
		}
	}
	if (ranges.length === 0) return null;
	return { source: "peerDependencies", ranges };
}

// 单包兼容判定 → 一条检查项。裸 * / 交叉元组 >= 在严格语义下对预发布宿主失败，
// 而部分宿主检查面不带 includePrerelease——只要有一个已知宿主严格不过即 FAIL。
export function checkManifestCompatibility(pkg, knownVersions, namePrefix = "manifest") {
	const pkgName = typeof pkg.name === "string" && pkg.name ? pkg.name : "(unnamed)";
	const name = `${namePrefix}:${pkgName}`;
	const rangeInfo = compatibilityRange(pkg);
	if (!rangeInfo) {
		return [{ level: "WARN", name, detail: "无 engines.dsh 且无 @deepseek-ai/dsh* peer——宿主兼容面未声明，任何宿主都会尝试加载（建议显式声明 engines.dsh）" }];
	}
	const lines = [];
	let level = "OK";
	for (const range of rangeInfo.ranges) {
		if (range.startsWith("workspace:")) {
			level = level === "FAIL" ? "FAIL" : "WARN";
			lines.push(`${rangeInfo.source} '${range}' → workspace 协议离线无法判定（人工确认）`);
			continue;
		}
		const verdicts = [];
		let strictAll = true, unknown = false;
		for (const version of knownVersions) {
			const res = semverMiniSatisfies(version, range);
			if (!res) { unknown = true; verdicts.push(`${version}:写法不可判定`); continue; }
			verdicts.push(res.strictOk ? `${version}:ok` : `${version}:严格FAIL`);
			if (!res.strictOk) strictAll = false;
		}
		if (unknown) {
			level = level === "FAIL" ? "FAIL" : "WARN";
			lines.push(`${rangeInfo.source} '${range}' → ${verdicts.join(", ")}（范围写法超出 doctor 识别子集，人工确认）`);
		} else if (!strictAll) {
			level = "FAIL";
			lines.push(`${rangeInfo.source} '${range}' → ${verdicts.join(", ")}；严格判定不过的范围（* 或交叉元组 >=）在部分宿主检查面会静默跳过插件（0.3.0 事故类），改用显式 OR 预发布范围如 '^0.2.2-rc.5 || ^0.3.0-rc.1'`);
		} else {
			lines.push(`${rangeInfo.source} '${range}' → ${verdicts.join(", ")}`);
		}
	}
	return [{ level, name, detail: lines.join("；") }];
}

// 与 scripts/build.mjs digestDirectory 完全同算法：排序遍历、d\0/f\0 帧、latin1、
// CRLF→LF、跳过评测设施目录 lab-t2。改动 build.mjs 时此处必须同步。
export async function computeModeDigest(directory) {
	const { createHash } = await import("node:crypto");
	const { readdir, readFile } = await import("node:fs/promises");
	const hash = createHash("sha256");

	async function visit(current, relative) {
		const entries = await readdir(current, { withFileTypes: true });
		entries.sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0);
		for (const entry of entries) {
			if (entry.isDirectory() && entry.name === "lab-t2") continue;
			const absolute = path.join(current, entry.name);
			const child = relative === "" ? entry.name : `${relative}/${entry.name}`;
			if (entry.isDirectory()) {
				hash.update(`d\0${child}\0`);
				await visit(absolute, child);
			} else if (entry.isFile()) {
				hash.update(`f\0${child}\0`);
				const content = await readFile(absolute);
				hash.update(Buffer.from(content.toString("latin1").replace(/\r\n/g, "\n"), "latin1"));
				hash.update("\0");
			}
		}
	}

	await visit(directory, "");
	return `sha256:${hash.digest("hex")}`;
}

// 构建新鲜度：lib/mode-digests.json 与 modes/ 现算 digest 逐项比对。
export async function checkBuildFreshness(root) {
	const items = [];
	const digestsFile = path.join(root, "lib", "mode-digests.json");
	let manifest = null;
	try { manifest = JSON.parse(fs.readFileSync(digestsFile, "utf8")); } catch { manifest = null; }
	if (!manifest || manifest.schemaVersion !== 1 || typeof manifest.modes !== "object" || manifest.modes === null) {
		items.push({ level: "FAIL", name: "build:mode-digests", detail: `${digestsFile} 缺失或 schema 非法——在包根运行 npm run build` });
		return items;
	}
	const modesRoot = path.join(root, "modes");
	let actual;
	try {
		const entries = await fs.promises.readdir(modesRoot, { withFileTypes: true });
		actual = {};
		for (const entry of entries.filter((item) => item.isDirectory()).sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)) {
			try { await fs.promises.stat(path.join(modesRoot, entry.name, "preset.yml")); } catch { continue; }
			actual[entry.name] = await computeModeDigest(path.join(modesRoot, entry.name));
		}
	} catch (err) {
		items.push({ level: "FAIL", name: "build:modes-root", detail: `modes/ 不可读：${err?.message ?? err}` });
		return items;
	}
	for (const [name, digest] of Object.entries(actual)) {
		if (manifest.modes[name] !== digest) {
			items.push({ level: "FAIL", name: `build:${name}`, detail: `digest 与 lib/mode-digests.json 不一致——modes/${name} 在构建后有改动，运行 npm run build 刷新` });
		}
	}
	for (const name of Object.keys(manifest.modes)) {
		if (!(name in actual)) {
			items.push({ level: "FAIL", name: `build:${name}`, detail: `lib/mode-digests.json 含已不存在的模式 ${name}——运行 npm run build 刷新` });
		}
	}
	return items;
}

// 插件产物：package.json 可读 + main 入口文件真实存在。
export async function checkPluginEntries(root) {
	const items = [];
	const pluginsRoot = path.join(root, "plugins");
	let entries;
	try { entries = await fs.promises.readdir(pluginsRoot, { withFileTypes: true }); } catch (err) {
		return [{ level: "FAIL", name: "plugin:plugins-root", detail: `plugins/ 不可读：${err?.message ?? err}` }];
	}
	for (const entry of entries.filter((item) => item.isDirectory()).sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)) {
		// node_modules/.runtime 等桥接与树内安装目录不是插件
		if (entry.name.startsWith(".") || entry.name === "node_modules") continue;
		const pluginDir = path.join(pluginsRoot, entry.name);
		let pkg = null;
		try { pkg = JSON.parse(fs.readFileSync(path.join(pluginDir, "package.json"), "utf8")); } catch { pkg = null; }
		if (!pkg) {
			items.push({ level: "FAIL", name: `plugin:${entry.name}`, detail: "package.json 缺失或非法" });
			continue;
		}
		const main = typeof pkg.main === "string" && pkg.main ? pkg.main : "index.js";
		try { await fs.promises.stat(path.join(pluginDir, main)); } catch {
			items.push({ level: "FAIL", name: `plugin:${entry.name}`, detail: `main 入口缺失：${main}` });
		}
	}
	return items;
}

function detectDshRuntimeVersion(dshHome) {
	const candidates = [
		path.join(dshHome, "profiles", "web", "node_modules", "@deepseek-ai", "dsh-mcp-client", "package.json"),
		path.join(dshHome, "profiles", "node_modules", "@deepseek-ai", "dsh-mcp-client", "package.json"),
		path.join(dshHome, "profiles", "web", "node_modules", "@deepseek-ai", "dsh-settings", "package.json"),
		path.join(dshHome, "profiles", "node_modules", "@deepseek-ai", "dsh-settings", "package.json")
	];
	for (const file of candidates) {
		try {
			const version = JSON.parse(fs.readFileSync(file, "utf8")).version;
			if (typeof version === "string" && version) return version;
		} catch { /* 探测下一处 */ }
	}
	return null;
}

async function collectRootManifests(root) {
	const manifests = [];
	try { manifests.push(JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"))); } catch { manifests.push(null); }
	const pluginsRoot = path.join(root, "plugins");
	let entries = [];
	try { entries = await fs.promises.readdir(pluginsRoot, { withFileTypes: true }); } catch { /* 空清单面 */ }
	for (const entry of entries.filter((item) => item.isDirectory()).sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)) {
		try { manifests.push(JSON.parse(fs.readFileSync(path.join(pluginsRoot, entry.name, "package.json"), "utf8"))); } catch { /* plugin 检查项已覆盖 */ }
	}
	return manifests;
}

// 部署面：$DSH_HOME 里的预设链接、profile 登记完整性、已装 dsh 版本兼容、安全指令落地。
export async function checkDeployment(root, dshHome) {
	const items = [];
	if (!existsAny(dshHome)) {
		items.push({ level: "WARN", name: "deploy:dsh-home", detail: `${dshHome} 不存在——尚未部署，跳过部署面检查（先运行 deploy.mjs）` });
		return items;
	}

	// 1. 预设链接必须指回本包 modes/
	const presetLink = path.join(dshHome, ".agent-presets");
	let target = null;
	try { target = fs.readlinkSync(presetLink); } catch { /* 缺失或实体目录 */ }
	if (!target) {
		items.push({ level: "WARN", name: "deploy:preset-link", detail: `${presetLink} 缺失——预设不可被发现，重跑 deploy.mjs 建立` });
	} else {
		const resolved = path.resolve(path.dirname(presetLink), target);
		const expected = path.join(root, "modes");
		if (resolved === expected) {
			items.push({ level: "OK", name: "deploy:preset-link", detail: `${target} → modes/` });
		} else {
			items.push({ level: "FAIL", name: "deploy:preset-link", detail: `${presetLink} 指向 ${resolved}，应为 ${expected}——重跑 deploy.mjs（旧链接会自动备份）` });
		}
	}

	// 2. profile 登记：@dsh-external/* 依赖 link 目标存在 + 宿主平面 bundles 完整
	const profilePkgFile = path.join(dshHome, "profiles", "web", "package.json");
	let profile = null;
	try { profile = JSON.parse(fs.readFileSync(profilePkgFile, "utf8")); } catch { profile = null; }
	if (!profile) {
		items.push({ level: "WARN", name: "deploy:profile", detail: `${profilePkgFile} 不可读——运行时未安装或部署不完整，重跑 deploy.mjs` });
	} else {
		const deps = profile.dependencies ?? {};
		let depIssues = 0;
		for (const [depName, depValue] of Object.entries(deps)) {
			if (!depName.startsWith("@dsh-external/")) continue;
			const linkTarget = typeof depValue === "string" && depValue.startsWith("link:") ? depValue.slice(5) : null;
			if (!linkTarget || !existsAny(linkTarget)) {
				depIssues++;
				items.push({ level: "FAIL", name: "deploy:profile", detail: `${depName} 登记为 '${depValue}' 但目标不存在——本包被移动过？重跑 deploy.mjs 刷新登记` });
			}
		}
		const bundles = Array.isArray(profile.dsh?.profile?.bundles) ? profile.dsh.profile.bundles : [];
		const missingBundles = [...HOST_PLUGINS.map((n) => `@dsh-external/${n}`), "@dsh-external/dsh-redteam-model"]
			.filter((pkg) => !bundles.includes(pkg));
		if (missingBundles.length > 0) {
			depIssues++;
			items.push({ level: "FAIL", name: "deploy:profile", detail: `bundles 缺少宿主平面登记：${missingBundles.join(", ")}——重跑 deploy.mjs` });
		}
		if (depIssues === 0) {
			items.push({ level: "OK", name: "deploy:profile", detail: `profile 依赖与 bundles 完整（${HOST_PLUGINS.length} 宿主插件 + 根 bundle）` });
		}
	}

	// 3. 已装 dsh 版本 × 全部清单（engines.dsh / dsh* peer）严格判定
	const runtime = detectDshRuntimeVersion(dshHome);
	if (!runtime) {
		items.push({ level: "WARN", name: "deploy:runtime", detail: "无法探测已安装 dsh 版本（未安装或布局变化）——跳过运行时兼容判定" });
	} else {
		const manifests = await collectRootManifests(root);
		let fails = 0, unknowns = 0, total = 0;
		for (const pkg of manifests) {
			if (!pkg || !compatibilityRange(pkg)) continue;
			for (const item of checkManifestCompatibility(pkg, [runtime], "runtime")) {
				total++;
				if (item.level === "FAIL") fails++;
				if (item.level === "WARN") unknowns++;
			}
		}
		if (fails > 0) {
			items.push({ level: "FAIL", name: "deploy:runtime", detail: `已装 dsh ${runtime} 与 ${fails}/${total} 个清单严格判定不兼容——boot 会跳过这些包（skipping profile bundle），升级插件版本或降级宿主` });
		} else if (unknowns > 0) {
			items.push({ level: "WARN", name: "deploy:runtime", detail: `已装 dsh ${runtime}：${unknowns} 个清单范围写法无法离线判定（人工确认）` });
		} else {
			items.push({ level: "OK", name: "deploy:runtime", detail: `已装 dsh ${runtime} 与全部清单严格兼容` });
		}
	}

	// 4. 安全预设指令（反拒绝层落地物）
	const secAgents = path.join(dshHome, "AGENTS.security.md");
	if (!existsAny(secAgents)) {
		items.push({ level: "WARN", name: "deploy:security-agents", detail: `${secAgents} 缺失——安全协作规范未落地，重跑 deploy.mjs 恢复` });
	} else {
		items.push({ level: "OK", name: "deploy:security-agents", detail: `${secAgents}` });
	}
	return items;
}

// 聚合入口：items + 退出码（任一 FAIL → 1）。
export async function collectDoctorChecks({ root, dshHome, knownVersions = KNOWN_HOST_VERSIONS } = {}) {
	const items = [];

	// 清单兼容：根包 + 全部插件，对已知宿主版本矩阵
	const manifests = await collectRootManifests(root);
	let manifestCount = 0;
	for (const pkg of manifests) {
		if (!pkg) {
			items.push({ level: "FAIL", name: "manifest:root", detail: `${path.join(root, "package.json")} 缺失或非法` });
			continue;
		}
		items.push(...checkManifestCompatibility(pkg, knownVersions));
		manifestCount++;
	}
	if (manifestCount === 0) {
		items.push({ level: "FAIL", name: "manifest:root", detail: `未找到任何可读清单（根 + plugins/*/package.json）` });
	}

	items.push(...await checkBuildFreshness(root));
	items.push(...await checkPluginEntries(root));
	items.push(...await checkDeployment(root, dshHome));

	const exitCode = items.some((item) => item.level === "FAIL") ? 1 : 0;
	return { items, exitCode };
}
