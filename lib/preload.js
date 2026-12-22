// src/manager.ts
import {
  copyFileSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  renameSync,
  rmdirSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync
} from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
var IS_WIN = process.platform === "win32";
function locateRoot() {
  return path.dirname(path.dirname(fileURLToPath(import.meta.url)));
}
function dshHome() {
  const configured = process.env.DSH_HOME?.trim();
  if (configured === void 0 || configured === "") return path.join(homedir(), ".dsh");
  if (configured === "~") return homedir();
  if (configured.startsWith("~/") || configured.startsWith("~\\")) {
    return path.resolve(homedir(), configured.slice(2));
  }
  return path.resolve(configured);
}
function activeProfile() {
  const argv = process.argv;
  const flag = argv.indexOf("--profile");
  const next = flag !== -1 ? argv[flag + 1] : void 0;
  if (next !== void 0 && !next.startsWith("-")) {
    return next;
  }
  for (const arg of argv) {
    const profileTail = arg.match(/[\\/]profiles[\\/]([^\\/]+)[\\/]?$/);
    if (profileTail !== null && profileTail[1] !== void 0) {
      return profileTail[1];
    }
  }
  return "web";
}
function profileWebDir() {
  return path.join(dshHome(), "profiles", activeProfile());
}
function profilePackageFile() {
  return path.join(profileWebDir(), "package.json");
}
function existsAny(target) {
  try {
    lstatSync(target);
    return true;
  } catch {
    return false;
  }
}
function titleFromDir(name2) {
  const base = name2.replace(/^dsh-/, "");
  return base.split("-").filter((part) => part !== "").map((part) => part.length <= 3 ? part.toUpperCase() : part.charAt(0).toUpperCase() + part.slice(1)).join(" ");
}
function scanPlugins(root = locateRoot()) {
  const pluginsRoot = path.join(root, "plugins");
  if (!existsSync(pluginsRoot)) return [];
  const names = readdirSync(pluginsRoot, { withFileTypes: true }).filter((entry) => entry.isDirectory()).map((entry) => entry.name).filter((name2) => !name2.startsWith(".") && name2 !== "node_modules").filter((name2) => existsSync(path.join(pluginsRoot, name2, "package.json"))).sort();
  return names.map((name2) => {
    const dir = path.join(pluginsRoot, name2);
    const raw = readJsonFile(path.join(dir, "package.json"));
    const pkg = raw ?? {};
    const mountPlane = name2 === "dsh-scanner-tools" || name2 === "dsh-semgrep-audit" ? "preset" : "host";
    return {
      name: name2,
      title: titleFromDir(name2),
      description: typeof pkg.description === "string" ? pkg.description : "",
      version: typeof pkg.version === "string" ? pkg.version : "0.0.0",
      mountPlane,
      dir
    };
  });
}
function readJsonFile(file) {
  try {
    return JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}
function isValidProfile(raw) {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return false;
  const profile = raw;
  if (profile.dependencies !== void 0 && (typeof profile.dependencies !== "object" || profile.dependencies === null || Array.isArray(profile.dependencies))) {
    return false;
  }
  const bundles = profile.dsh?.profile?.bundles;
  if (bundles !== void 0 && !Array.isArray(bundles)) return false;
  return true;
}
function readProfile() {
  const file = profilePackageFile();
  if (!existsSync(file)) return null;
  const raw = readJsonFile(file);
  return isValidProfile(raw) ? raw : null;
}
function backupFile(file) {
  if (!existsSync(file)) return void 0;
  const backup = `${file}.bak-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  copyFileSync(file, backup);
  return backup;
}
function atomicWriteJson(file, value) {
  const dir = path.dirname(file);
  mkdirSync(dir, { recursive: true });
  const temp = `${file}.tmp-${process.pid}-${Date.now()}`;
  const body = `${JSON.stringify(value, null, 2)}
`;
  writeFileSync(temp, body, "utf8");
  try {
    renameSync(temp, file);
  } catch (error) {
    rmSync(temp, { force: true });
    throw error;
  }
}
function writeProfileWithBackup(profile) {
  const file = profilePackageFile();
  const backup = backupFile(file);
  atomicWriteJson(file, profile);
  return backup;
}
function addBundle(profile, pkg) {
  profile.dsh ??= {};
  profile.dsh.profile ??= {};
  profile.dsh.profile.bundles ??= [];
  if (!profile.dsh.profile.bundles.includes(pkg)) profile.dsh.profile.bundles.push(pkg);
}
function removeBundle(profile, pkg) {
  const bundles = profile.dsh?.profile?.bundles;
  if (bundles === void 0) return;
  profile.dsh.profile.bundles = bundles.filter((candidate) => candidate !== pkg);
}
function normalizeBundle(profile, plugin) {
  const pkg = pluginDependencyName(plugin);
  removeBundle(profile, pkg);
  if (plugin.mountPlane === "host") addBundle(profile, pkg);
}
function pluginDependencyName(plugin) {
  return `@dsh-external/${plugin.name}`;
}
function collectionPackageName(root) {
  const raw = readJsonFile(path.join(root, "package.json"));
  return typeof raw?.name === "string" && raw.name !== "" ? raw.name : void 0;
}
function materializePresetLink(plugin) {
  if (!existsAny(plugin.dir)) return false;
  const target = path.join(profileWebDir(), "node_modules", ...pluginDependencyName(plugin).split("/"));
  try {
    lstatSync(target);
    if (existsSync(target)) return false;
    unlinkSync(target);
  } catch {
  }
  try {
    mkdirSync(path.dirname(target), { recursive: true });
    return makeDirLink(plugin.dir, target);
  } catch {
    return false;
  }
}
function healPresetPlanePlugins(root = locateRoot()) {
  const profile = readProfile();
  if (profile === null) return null;
  profile.dependencies ??= {};
  const self = collectionPackageName(root);
  if (self === void 0 || profile.dependencies[self] === void 0) return null;
  const restored = [];
  const materialized = [];
  for (const plugin of scanPlugins(root)) {
    if (plugin.mountPlane !== "preset") continue;
    const pkg = pluginDependencyName(plugin);
    if (profile.dependencies[pkg] === void 0) {
      profile.dependencies[pkg] = `link:${plugin.dir}`;
      normalizeBundle(profile, plugin);
      restored.push(pkg);
    }
    if (materializePresetLink(plugin)) materialized.push(pkg);
  }
  const notes = [];
  if (restored.length > 0) {
    writeProfileWithBackup(profile);
    notes.push(`restored preset-plane dependencies: ${restored.join(", ")}`);
  }
  if (materialized.length > 0) notes.push(`materialized preset-plane links: ${materialized.join(", ")}`);
  return notes.length === 0 ? null : notes.join("; ");
}
function ensureLinkType() {
  return IS_WIN ? "junction" : "dir";
}
function makeDirLink(src, dst) {
  if (IS_WIN && !existsAny(src)) return false;
  symlinkSync(src, dst, ensureLinkType());
  return true;
}
var LEGACY_STALE_DIGEST = `sha256:${"0".repeat(64)}`;

// src/preload.ts
var name = "dsh-redteam-model-preload";
var inject = [];
function apply() {
}
try {
  healPresetPlanePlugins();
} catch {
}
export {
  apply,
  inject,
  name
};
