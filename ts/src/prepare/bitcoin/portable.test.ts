import { expect, it } from 'vitest'
import { prepareBitcoin, checkBitcoinSendable } from './index.js'
import type { BitcoinPreparationDeps } from './types.js'
const chainGid = 'bip122:000000000019d6689c085ae165831e93'
const sourceAddress = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'
it('rejects an explicitly empty selection instead of silently selecting coins', async () => {
 const deps: BitcoinPreparationDeps = {
  network: { chainGid, environment: 'mainnet' }, sourceId: 'rpc', utxoSourceId: 'utxos',
  genesis: async () => chainGid, feeRate: async () => ({ numerator: 1n, denominator: 1n }),
  readUtxos: async () => [], now: () => 1, isAccessError: () => false,
 }
 await expect(prepareBitcoin({ chainGid, sourceAddress, addressFormat: 'p2wpkh', action: { kind: 'transfer', to: sourceAddress, amount: '1000' }, selectedOutpoints: [] }, deps)).rejects.toMatchObject({ code: 'invalid-input' })
})
it('refuses a first-write check without reviewed source facts', async () => {
 const prepared = { family: 'bitcoin' as const, chainGid, sourceAddress, parameters: { family: 'bitcoin' as const, action: { kind: 'transfer' as const, to: sourceAddress, amount: '1', inputs: [{ txid: 'a'.repeat(64), vout: 0, amount: '2', script_pubkey: '0014' }] } } }
 await expect(checkBitcoinSendable(prepared, {} as BitcoinPreparationDeps)).rejects.toMatchObject({ code: 'invalid-input' })
})
