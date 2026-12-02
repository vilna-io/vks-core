import { readdir, readFile, writeFile } from 'node:fs/promises'
import { existsSync, statSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
const root = fileURLToPath(new URL('../', import.meta.url))
const orval = JSON.parse(await readFile(root + 'node_modules/orval/package.json', 'utf8'))
const binary = typeof orval.bin === 'string' ? orval.bin : orval.bin.orval
execFileSync(process.execPath, [root + 'node_modules/orval/' + binary, '--config', 'orval.config.ts'], { cwd: root, stdio: 'inherit' })
// Normalize every relative model import/export, including Orval's barrel exports.
async function normalize(directory) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = directory + '/' + entry.name
    if (entry.isDirectory()) await normalize(path)
    else if (entry.name.endsWith('.ts')) {
      const source = await readFile(path, 'utf8')
      const normalized = source.replace(/((?:from\s*|import\s*)['"])(\.{1,2}\/[^'"\n]+)(['"])/g, (_, before, specifier, after) => {
        if (/\.[cm]?js$/.test(specifier)) return before + specifier + after
        const target = resolve(dirname(path), specifier)
        const suffix = existsSync(target) && statSync(target).isDirectory() ? '/index.js' : '.js'
        return before + specifier.replace(/\.ts$/, '') + suffix + after
      })
      if (normalized !== source) await writeFile(path, normalized)
    }
  }
}
await normalize(root + 'src/contracts/generated')
