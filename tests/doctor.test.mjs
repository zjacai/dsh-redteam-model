import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import test from 'node:test'

import {
  HOST_PLUGINS,
  KNOWN_HOST_VERSIONS,
  checkBuildFreshness,
  checkDeployment,
  checkManifestCompatibility,
  checkPluginEntries,
  collectDoctorChecks,
  computeModeDigest,
  semverMiniSatisfies,
} from '../deploy/doctor.mjs'

const HOSTS = KNOWN_HOST_VERSIONS

// 健康夹具：清单声明 engines.dsh、digests 新鲜、插件入口齐全、home 内
// 预设链接/profile 登记/运行时版本/安全指令全部就位。
async function buildHealthyFixture() {
  const root = mkdtempSync(path.join(tmpdir(), 'doctor-fixture-'))
  const home = path.join(root, 'home')
  const modeDir = path.join(root, 'modes', 'alpha')
  mkdirSync(modeDir, { recursive: true })
  writeFileSync(path.join(modeDir, 'preset.yml'), 'id: alpha\n')
  const digest = await computeModeDigest(modeDir)
  mkdirSync(path.join(root, 'lib'), { recursive: true })
  writeFileSync(
    path.join(root, 'lib', 'mode-digests.json'),
    `${JSON.stringify({ schemaVersion: 1, modes: { alpha: digest } }, null, 2)}\n`,
  )
  const pluginDir = path.join(root, 'plugins', 'dsh-stage-gate')
  mkdirSync(pluginDir, { recursive: true })
  writeFileSync(
    path.join(pluginDir, 'package.json'),
    JSON.stringify({ name: '@dsh-external/dsh-stage-gate', version: '1.0.0', main: 'index.js', engines: { dsh: '^0.2.1-rc.0 || ^0.2.2-rc.5 || ^0.3.0-rc.1' } }),
  )
  writeFileSync(path.join(pluginDir, 'index.js'), 'export default {}\n')
  writeFileSync(
    path.join(root, 'package.json'),
    JSON.stringify({ name: 'fixture-model', version: '1.0.0', engines: { dsh: '^0.2.1-rc.0 || ^0.2.2-rc.5 || ^0.3.0-rc.1' } }),
  )
  const mcpDir = path.join(home, 'profiles', 'web', 'node_modules', '@deepseek-ai', 'dsh-mcp-client')
  mkdirSync(mcpDir, { recursive: true })
  writeFileSync(
    path.join(mcpDir, 'package.json'),
    JSON.stringify({ name: '@deepseek-ai/dsh-mcp-client', version: '0.3.0-rc.2' }),
  )
  symlinkSync(path.join(root, 'modes'), path.join(home, '.agent-presets'), 'dir')
  writeFileSync(path.join(home, 'AGENTS.security.md'), '# Security Testing Collaboration Support Specification\n')
  writeFileSync(
    path.join(home, 'profiles', 'web', 'package.json'),
    JSON.stringify({
      name: 'dsh-profile-web',
      private: true,
      dependencies: {
        '@dsh-external/dsh-stage-gate': `link:${pluginDir}`,
        '@dsh-external/dsh-redteam-model': `link:${root}`,
      },
      dsh: { profile: { bundles: [...HOST_PLUGINS.map((n) => `@dsh-external/${n}`), '@dsh-external/dsh-redteam-model'] } },
    }),
  )
  return { root, home }
}

test('semverMiniSatisfies reproduces the 0.3.0 incident classes', () => {
  assert.deepEqual(semverMiniSatisfies('0.3.0-rc.2', '>=0.1.0-rc.6'), { strictOk: false, looseOk: true })
  assert.deepEqual(semverMiniSatisfies('0.3.0-rc.2', '*'), { strictOk: false, looseOk: true })
  assert.deepEqual(semverMiniSatisfies('1.2.3', '*'), { strictOk: true, looseOk: true })
  assert.deepEqual(semverMiniSatisfies('0.3.0-rc.2', '~1.2.3'), null)
})

test('semverMiniSatisfies accepts explicit OR prerelease ranges on all known hosts', () => {
  const range = '^0.2.1-rc.0 || ^0.2.2-rc.5 || ^0.3.0-rc.1'
  for (const host of HOSTS) {
    assert.deepEqual(semverMiniSatisfies(host, range), { strictOk: true, looseOk: true }, host)
  }
  assert.deepEqual(semverMiniSatisfies('0.3.0-rc.2', '^0.3.0-rc.1'), { strictOk: true, looseOk: true })
  assert.deepEqual(semverMiniSatisfies('0.2.2-rc.5', '0.2.2-rc.5'), { strictOk: true, looseOk: true })
})

test('semverMiniSatisfies keeps caret upper bounds and prerelease gating', () => {
  assert.equal(semverMiniSatisfies('0.3.0-rc.2', '^0.2.2-rc.5').strictOk, false)
  assert.equal(semverMiniSatisfies('0.4.0-rc.0', '^0.3.0-rc.1').strictOk, false)
  assert.equal(semverMiniSatisfies('0.2.2-rc.5', '^0.2.1-rc.3').strictOk, false)
})

test('checkManifestCompatibility FAILs bare * peer and passes explicit engines.dsh', () => {
  const star = checkManifestCompatibility(
    { name: 'fixture-plugin', peerDependencies: { '@deepseek-ai/dsh-tools': '*' } },
    HOSTS,
  )
  assert.equal(star.length, 1)
  assert.equal(star[0].level, 'FAIL')
  assert.match(star[0].detail, /显式 OR 预发布范围/)

  const ok = checkManifestCompatibility(
    { name: 'fixture-plugin', engines: { dsh: '^0.2.1-rc.0 || ^0.2.2-rc.5 || ^0.3.0-rc.1' } },
    HOSTS,
  )
  assert.equal(ok[0].level, 'OK')

  const workspace = checkManifestCompatibility(
    { name: 'fixture-plugin', engines: { dsh: 'workspace:*' } },
    HOSTS,
  )
  assert.equal(workspace[0].level, 'WARN')

  const unknown = checkManifestCompatibility({ name: 'fixture-plugin', engines: { dsh: '~1.2.3' } }, HOSTS)
  assert.equal(unknown[0].level, 'WARN')

  const undeclared = checkManifestCompatibility({ name: 'fixture-plugin' }, HOSTS)
  assert.equal(undeclared[0].level, 'WARN')
})

test('computeModeDigest is deterministic, CRLF-insensitive and lab-t2-excluded', async () => {
  const root = mkdtempSync(path.join(tmpdir(), 'doctor-digest-'))
  const modeDir = path.join(root, 'alpha')
  mkdirSync(path.join(modeDir, 'sub'), { recursive: true })
  writeFileSync(path.join(modeDir, 'preset.yml'), 'id: alpha\n')
  writeFileSync(path.join(modeDir, 'sub', 'a.txt'), 'hello\n')
  const base = await computeModeDigest(modeDir)
  assert.match(base, /^sha256:[0-9a-f]{64}$/)

  writeFileSync(path.join(modeDir, 'sub', 'a.txt'), 'hello\r\n')
  assert.equal(await computeModeDigest(modeDir), base)

  writeFileSync(path.join(modeDir, 'sub', 'a.txt'), 'hello!\n')
  assert.notEqual(await computeModeDigest(modeDir), base)

  writeFileSync(path.join(modeDir, 'sub', 'a.txt'), 'hello\n')
  mkdirSync(path.join(modeDir, 'lab-t2'), { recursive: true })
  writeFileSync(path.join(modeDir, 'lab-t2', 'run.json'), '{"runs": 1}\n')
  assert.equal(await computeModeDigest(modeDir), base)
})

test('repo build artifacts are fresh against lib/mode-digests.json', async () => {
  const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..')
  const items = await checkBuildFreshness(repoRoot)
  assert.deepEqual(items, [])
})

test('checkBuildFreshness detects tampered, stale and missing digests', async () => {
  const { root } = await buildHealthyFixture()

  assert.deepEqual(await checkBuildFreshness(root), [])

  writeFileSync(path.join(root, 'lib', 'mode-digests.json'), JSON.stringify({ schemaVersion: 1, modes: { alpha: 'sha256:dead' } }))
  const tampered = await checkBuildFreshness(root)
  assert.equal(tampered.length, 1)
  assert.equal(tampered[0].level, 'FAIL')
  assert.equal(tampered[0].name, 'build:alpha')

  writeFileSync(path.join(root, 'lib', 'mode-digests.json'), JSON.stringify({ schemaVersion: 1, modes: { ghost: 'sha256:dead' } }))
  const stale = await checkBuildFreshness(root)
  assert.deepEqual(
    stale.map((item) => item.name),
    ['build:alpha', 'build:ghost'],
  )

  writeFileSync(path.join(root, 'lib', 'mode-digests.json'), 'not-json')
  const invalid = await checkBuildFreshness(root)
  assert.equal(invalid[0].name, 'build:mode-digests')
})

test('checkPluginEntries flags missing main entry and broken manifest', async () => {
  const { root } = await buildHealthyFixture()
  assert.deepEqual(await checkPluginEntries(root), [])

  // 桥接与树内安装目录不是插件，不计检查项
  mkdirSync(path.join(root, 'plugins', 'node_modules', '@deepseek-ai'), { recursive: true })
  mkdirSync(path.join(root, 'plugins', '.runtime'), { recursive: true })
  assert.deepEqual(await checkPluginEntries(root), [])

  writeFileSync(path.join(root, 'plugins', 'dsh-stage-gate', 'package.json'), JSON.stringify({ name: '@dsh-external/dsh-stage-gate', main: 'lib/nope.js' }))
  const missing = await checkPluginEntries(root)
  assert.equal(missing.length, 1)
  assert.equal(missing[0].level, 'FAIL')
  assert.match(missing[0].detail, /lib\/nope\.js/)

  writeFileSync(path.join(root, 'plugins', 'dsh-stage-gate', 'package.json'), '{oops')
  const broken = await checkPluginEntries(root)
  assert.equal(broken[0].level, 'FAIL')
})

test('checkDeployment passes on a healthy home and warns on an empty one', async () => {
  const { root, home } = await buildHealthyFixture()

  const healthy = await checkDeployment(root, home)
  assert.deepEqual(
    healthy.map((item) => [item.level, item.name]),
    [['OK', 'deploy:preset-link'], ['OK', 'deploy:profile'], ['OK', 'deploy:runtime'], ['OK', 'deploy:security-agents']],
  )

  const empty = path.join(root, 'empty-home')
  mkdirSync(empty, { recursive: true })
  const warns = await checkDeployment(root, empty)
  assert.deepEqual(
    warns.map((item) => [item.level, item.name]),
    [['WARN', 'deploy:preset-link'], ['WARN', 'deploy:profile'], ['WARN', 'deploy:runtime'], ['WARN', 'deploy:security-agents']],
  )

  const missing = await checkDeployment(root, path.join(root, 'absent'))
  assert.deepEqual(missing, [{ level: 'WARN', name: 'deploy:dsh-home', detail: missing[0].detail }])
})

test('checkDeployment FAILs on wrong link target, incomplete bundles and incompatible runtime', async () => {
  const { root, home } = await buildHealthyFixture()

  const wrongHome = path.join(root, 'wrong-home')
  mkdirSync(wrongHome, { recursive: true })
  symlinkSync(path.join(root, 'elsewhere'), path.join(wrongHome, '.agent-presets'), 'dir')
  const wrong = await checkDeployment(root, wrongHome)
  const linkFail = wrong.find((item) => item.name === 'deploy:preset-link')
  assert.equal(linkFail.level, 'FAIL')
  assert.match(linkFail.detail, /应为/)

  const profileFile = path.join(home, 'profiles', 'web', 'package.json')
  const partial = JSON.parse(readFileSync(profileFile, 'utf8'))
  partial.dsh.profile.bundles = partial.dsh.profile.bundles.filter((n) => n !== '@dsh-external/dsh-sec-enforce')
  writeFileSync(profileFile, JSON.stringify(partial))
  const bundleCheck = await checkDeployment(root, home)
  const bundleFail = bundleCheck.find((item) => item.name === 'deploy:profile')
  assert.equal(bundleFail.level, 'FAIL')
  assert.match(bundleFail.detail, /dsh-sec-enforce/)

  const runtimeFile = path.join(home, 'profiles', 'web', 'node_modules', '@deepseek-ai', 'dsh-mcp-client', 'package.json')
  writeFileSync(runtimeFile, JSON.stringify({ name: '@deepseek-ai/dsh-mcp-client', version: '9.9.9' }))
  const runtimeCheck = await checkDeployment(root, home)
  const runtimeFail = runtimeCheck.find((item) => item.name === 'deploy:runtime')
  assert.equal(runtimeFail.level, 'FAIL')
  assert.match(runtimeFail.detail, /9\.9\.9/)
})

test('collectDoctorChecks aggregates exit code from any FAIL item', async () => {
  const { root, home } = await buildHealthyFixture()

  const healthy = await collectDoctorChecks({ root, dshHome: home })
  assert.equal(healthy.exitCode, 0)
  assert.ok(healthy.items.every((item) => item.level === 'OK'))
  assert.ok(healthy.items.some((item) => item.name.startsWith('manifest:')))

  writeFileSync(
    path.join(root, 'lib', 'mode-digests.json'),
    JSON.stringify({ schemaVersion: 1, modes: { alpha: 'sha256:dead' } }),
  )
  const failing = await collectDoctorChecks({ root, dshHome: home })
  assert.equal(failing.exitCode, 1)
  assert.ok(failing.items.some((item) => item.name === 'build:alpha' && item.level === 'FAIL'))
})
