import { webcrypto } from 'node:crypto'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import vectors from './tron-core-vectors.json' with { type: 'json' }
import { encodeTronRawData, normalizedTronParameters } from './protocol.js'

beforeEach(() => { vi.stubGlobal('crypto', webcrypto) })
afterEach(() => { vi.unstubAllGlobals() })
// Encoding assertion moved from the app result-proof suite; signing/proof assertions stay with their owner.
it.each(vectors.vectors)('matches canonical $action.kind oracle bytes', async vector => {
  const parameters = normalizedTronParameters({ family: 'tron', action: vector.action,
    ref_block_bytes: '1234', ref_block_hash: '0102030405060708',
    timestamp_unix_ms: 1700000000000, expiration_unix_ms: 1700000060000 })
  expect(await encodeTronRawData('TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC', parameters)).toBe(vector.raw_data_hex)
})
