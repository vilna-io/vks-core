import { readFile, writeFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
const root = fileURLToPath(new URL('../', import.meta.url))
const manifest = JSON.parse(await readFile(new URL('../contracts/sources.json', import.meta.url), 'utf8'))
// Explicit sync is the only source-reading/network operation. Never rewrite a pin implicitly.
for (const source of manifest.sources) {
  if (!/^[a-f0-9]{40}$/.test(source.ref)) throw new Error('Source ref must be an immutable commit')
  const checkout = process.env[source.name.toUpperCase() + '_CONTRACT_REPO']
  const bytes = checkout
    ? execFileSync('git', ['-C', checkout, 'show', source.ref + ':' + source.path])
    : Buffer.from(await (async () => {
        const response = await fetch(source.repository.replace('https://github.com/', 'https://raw.githubusercontent.com/') + '/' + source.ref + '/' + source.path)
        if (!response.ok) throw new Error('Contract fetch failed: ' + response.status)
        return await response.arrayBuffer()
      })())
  if (createHash('sha256').update(bytes).digest('hex') !== source.sha256) throw new Error('Pinned source hash mismatch: ' + source.name)
  await writeFile(root + 'contracts/' + source.snapshot, bytes)
}
