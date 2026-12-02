import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const run = (command, args, cwd = root) => execFileSync(command, args, { cwd, stdio: 'inherit' })
const capture = (command, args, cwd = root) => execFileSync(command, args, { cwd, encoding: 'utf8' }).trim()
const pkg = JSON.parse(readFileSync(join(root, 'package.json')))
const lock = JSON.parse(readFileSync(join(root, 'package-lock.json')))
assert.equal(pkg.name, '@vilna/vks-actions')
assert.equal(lock.name, pkg.name)
assert.equal(lock.version, pkg.version)
assert.equal(lock.packages[''].version, pkg.version)
assert.match(pkg.version, /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/)
const source = capture('git', ['rev-parse', 'HEAD'])
assert.equal(capture('git', ['status', '--porcelain', '--untracked-files=normal']), '', 'Use a clean checkout')
const tag = `ts/v${pkg.version}`
assert.equal(capture('git', ['tag', '--list', tag]), '', 'Source tag already exists')
const output = resolve(root, 'release')
assert(!existsSync(output), 'Remove the previous release directory before qualifying again')
// npm ci normally invokes prepare. Check already builds; suppress that extra build.
run('npm', ['ci', '--ignore-scripts'])
run('npm', ['run', 'check'])
assert.equal(capture('git', ['status', '--porcelain', '--untracked-files=normal']), '', 'Checks changed the source checkout')
const temporary = mkdtempSync(join(tmpdir(), 'vks-actions-release-'))
try {
  const packed = JSON.parse(capture('npm', ['pack', '--ignore-scripts', '--json', '--pack-destination', temporary]))[0]
  const archive = join(temporary, packed.filename)
  assert.equal(packed.name, pkg.name)
  assert.equal(packed.version, pkg.version)
  for (const file of packed.files) {
    assert(file.path.startsWith('dist/') || ['package.json', 'README.md', 'LICENSE'].includes(file.path), `Unexpected archive file: ${file.path}`)
  }
  run('tar', ['-xzf', archive, '-C', temporary])
  const unpacked = join(temporary, 'package')
  const manifest = JSON.parse(readFileSync(join(unpacked, 'package.json')))
  assert.equal(manifest.name, pkg.name)
  assert.equal(manifest.version, pkg.version)
  assert.equal(manifest.license, 'Apache-2.0')
  assert.deepEqual(manifest.exports, pkg.exports)
  assert.equal(readFileSync(join(unpacked, 'dist/LICENSE'), 'utf8'), readFileSync(join(root, '../LICENSE'), 'utf8'))
  for (const entry of Object.values(manifest.exports)) {
    for (const key of ['types', 'import']) {
      assert(entry[key]?.startsWith('./dist/'))
      assert(existsSync(join(unpacked, entry[key])), `Missing export ${entry[key]}`)
    }
  }
  const consumer = join(temporary, 'consumer')
  run('mkdir', ['-p', consumer])
  writeFileSync(join(consumer, 'package.json'), JSON.stringify({ private: true, type: 'module' }))
  run('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund', archive], consumer)
  const imports = Object.keys(pkg.exports).map(path => `import * as entry${Object.keys(pkg.exports).indexOf(path)} from '${pkg.name}${path.slice(1)}';\nvoid entry${Object.keys(pkg.exports).indexOf(path)};`).join('\n')
  const smoke = `${imports}\nimport assert from 'node:assert/strict';
import { parseActionParameters } from '@vilna/vks-actions/contracts';
import { bitcoinFeeRate } from '@vilna/vks-actions/prepare/bitcoin';
assert.equal(parseActionParameters({}).ok, false);
assert.deepEqual(bitcoinFeeRate('0.0000001'), { numerator: 1n, denominator: 1n });
`
  writeFileSync(join(consumer, 'smoke.mjs'), smoke)
  run(process.execPath, ['smoke.mjs'], consumer)
  // Types resolve from the installed archive; only the compiler is borrowed.
  writeFileSync(join(consumer, 'smoke.ts'), `${imports}\nimport { parseActionParameters } from '@vilna/vks-actions/contracts';\nconst accepted: boolean = parseActionParameters({}).ok;\nvoid accepted;\n`)
  run(process.execPath, [join(root, 'node_modules/typescript/bin/tsc'), '--noEmit', '--strict', '--skipLibCheck', '--module', 'NodeNext', '--moduleResolution', 'NodeNext', '--target', 'ES2022', 'smoke.ts'], consumer)
  // Repository overrides do not protect consumers of the published package.
  run('npm', ['audit', '--omit=dev', '--audit-level=low'], consumer)
  run('npm', ['publish', archive, '--dry-run', '--ignore-scripts', '--access', 'public', '--registry', 'https://registry.npmjs.org'], consumer)
  run('mkdir', ['-p', output])
  run('cp', [archive, join(output, packed.filename)])
  writeFileSync(join(output, 'candidate.json'), JSON.stringify({ name: pkg.name, version: pkg.version, tag, source, archive: packed.filename }, null, 2) + '\n')
  console.log(JSON.stringify({ name: pkg.name, version: pkg.version, tag, source, archive: packed.filename }))
} finally {
  rmSync(temporary, { recursive: true, force: true })
}
