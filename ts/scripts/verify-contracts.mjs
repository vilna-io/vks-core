import { readdir, readFile, mkdtemp, mkdir, cp, rm, symlink } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
const root = fileURLToPath(new URL('../', import.meta.url))
const manifest = JSON.parse(await readFile(root + 'contracts/sources.json', 'utf8'))
for (const source of manifest.sources) {
  if (!/^[a-f0-9]{40}$/.test(source.ref)) throw new Error('Nonimmutable source ref')
  const hash = createHash('sha256').update(await readFile(root + 'contracts/' + source.snapshot)).digest('hex')
  if (hash !== source.sha256) throw new Error('Snapshot drift: ' + source.name)
}
async function tree(directory, prefix = '') {
  const result = {}
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const key = prefix + entry.name
    if (entry.isDirectory()) Object.assign(result, await tree(directory + '/' + entry.name, key + '/'))
    else result[key] = createHash('sha256').update(await readFile(directory + '/' + entry.name)).digest('hex')
  }
  return Object.fromEntries(Object.entries(result).sort(([a], [b]) => a.localeCompare(b)))
}
const generated = root + 'src/contracts/generated'
const before = await tree(generated)
const temporary = await mkdtemp(join(tmpdir(), 'vks-contracts-'))
try {
  await mkdir(join(temporary, 'scripts'))
  for (const path of ['contracts', 'orval.config.ts', 'tsconfig.json', 'scripts/generate-contracts.mjs']) {
    await cp(root + path, join(temporary, path), { recursive: true })
  }
  await symlink(root + 'node_modules', join(temporary, 'node_modules'), 'junction')
  execFileSync(process.execPath, [join(temporary, 'scripts/generate-contracts.mjs')], { cwd: temporary, stdio: 'inherit' })
  if (JSON.stringify(before) !== JSON.stringify(await tree(join(temporary, 'src/contracts/generated')))) throw new Error('Generated contract drift; run npm run generate and commit outputs')
} finally {
  await rm(temporary, { recursive: true, force: true })
}
