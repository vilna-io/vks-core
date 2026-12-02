import { presentEvm } from './families/evm.js'
import { presentTron } from './families/tron.js'
import { presentBitcoin } from './families/bitcoin.js'
import { failure, record } from './read.js'
import type { DisplayContext, PresentationResult } from './types.js'
/** Structural reading only: cryptographic verification remains Core's responsibility. */
export function presentCoreView(input: { kind: string; view: unknown }, context: DisplayContext): PresentationResult {
  const view = record(input.view)
  if (!view) return failure()
  if (!context.chainGid) return failure('context-mismatch')
  if (typeof view.network === 'string') {
    const embeddedGid = /\(((?:tron|bip122):[^)]+)\)$/u.exec(view.network)?.[1]
    if (embeddedGid !== undefined && embeddedGid !== context.chainGid) return failure('context-mismatch')
  }
  switch (view.family) {
    case 'evm': return context.chainGid.startsWith('eip155:') ? presentEvm(view, input.kind, context) : failure('context-mismatch')
    case 'tron': return context.chainGid.startsWith('tron:') ? presentTron(view, input.kind, context) : failure('context-mismatch')
    case 'bitcoin': return context.chainGid.startsWith('bip122:') ? presentBitcoin(view, input.kind, context) : failure('context-mismatch')
    default: return failure('unsupported-action')
  }
}
