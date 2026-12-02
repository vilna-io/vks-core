import { expect, it } from 'vitest'
import { prepareBitcoin, maximumBitcoin } from './prepare.js'
import { checkBitcoinPrepared, checkBitcoinSendable, inspectBitcoinParameters } from './revalidate.js'
import type { BitcoinPreparationInput, BitcoinPreparationDeps } from './types.js'
import { BitcoinUtxoUnavailableError } from './types.js'
import type { BitcoinCoin } from '../../contracts/preparation.js'
const chainGid = 'bip122:000000000019d6689c085ae165831e93'
const address = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'
const script = '0014751e76e8199196d454941c45d1b3a323f1433bd6'
const coin = (txid = 'a', amount = '10000'): BitcoinCoin => ({ txid: txid.repeat(64), vout: 0, amount, script_pubkey: script, confirmation: 'unknown' })
const input: BitcoinPreparationInput = { chainGid, sourceAddress: address, addressFormat: 'p2wpkh', action: { kind: 'transfer', to: address, amount: '9890' } }
function dependencies(readUtxos: BitcoinPreparationDeps['readUtxos']): BitcoinPreparationDeps {
 return { network: { chainGid, environment: 'mainnet' }, sourceId: 'rpc', utxoSourceId: 'coins', readUtxos, genesis: async () => chainGid, feeRate: async () => ({ numerator: 1n, denominator: 1n }), now: () => 123, isAccessError: () => false }
}
const serialize = (value: unknown) => JSON.stringify(value, (_, item: unknown) => typeof item === 'bigint' ? item.toString() : item)
it('prepares exact maximum and absorbs dust without an invented change output', async () => {
 const deps = dependencies(async () => [coin()])
 expect(await maximumBitcoin({ ...input, recipient: address }, deps)).toMatchObject({ state: 'ready', principal: { maximumBase: '9890' }, fee: { reserveBase: '110' }, chosenOutpoints: [`${'a'.repeat(64)}:0`] })
 expect(await prepareBitcoin(input, deps)).toMatchObject({ observations: { feeBase: '110', virtualSize: 110 }, parameters: { action: { change: '0' } } })
 expect(await prepareBitcoin({ ...input, action: { ...input.action, amount: '9800' } }, deps)).toMatchObject({ observations: { feeBase: '200' }, parameters: { action: { change: '0' } } })
})
it('distinguishes first creation repricing from immutable selected-input send feasibility', async () => {
 let coins = [coin()], numerator = 1n
 const deps = dependencies(async () => coins)
 deps.feeRate = async () => ({ numerator, denominator: 1n })
 const prepared = await prepareBitcoin(input, deps), before = serialize(prepared)
 coins = [coin(), coin('b', '50000')]
 await expect(checkBitcoinPrepared(prepared, deps)).resolves.toBeUndefined()
 numerator = 2n
 await expect(checkBitcoinSendable(prepared, deps)).resolves.toBeUndefined()
 await expect(checkBitcoinPrepared(prepared, deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
 coins = [coin('b', '50000')]
 await expect(checkBitcoinSendable(prepared, deps)).rejects.toMatchObject({ code: 'prerequisite-failed', details: { fields: ['input'] } })
 expect(serialize(prepared)).toBe(before)
})
it('retains manual order and never replaces missing selected outpoints', async () => {
 const deps = dependencies(async () => [coin(), coin('b')])
 const selectedOutpoints = [`${'b'.repeat(64)}:0`, `${'a'.repeat(64)}:0`]
 const prepared = await prepareBitcoin({ ...input, selectedOutpoints }, deps)
 expect(prepared.parameters.action.inputs.map(c => c.txid[0])).toEqual(['b', 'a'])
 await expect(prepareBitcoin({ ...input, selectedOutpoints: ['missing:0'] }, deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
 for (const keys of [[], [selectedOutpoints[0]!, selectedOutpoints[0]!]]) await expect(prepareBitcoin({ ...input, selectedOutpoints: keys }, deps)).rejects.toMatchObject({ code: 'invalid-input' })
})
it('copies input before async reads and owns returned coins recursively', async () => {
 const coins = [coin()], draft = { ...input, action: { ...input.action } }
 const deps = dependencies(async ({ chainGid: chain, sourceAddress }) => { expect(chain).toBe(chainGid); expect(sourceAddress).toBe(address); draft.action.amount = '1'; return coins })
 const prepared = await prepareBitcoin(draft, deps)
 expect(prepared.parameters.action).toMatchObject({ amount: '9890' })
 coins[0]!.amount = '1'
 expect(prepared.observations?.availableCoins[0]?.amount).toBe('10000')
 expect(Object.isFrozen(prepared.observations?.availableCoins[0])).toBe(true)
})
it('preserves an explicit exact fee rate without asking for a recommendation', async () => {
 const deps = dependencies(async () => [coin('a', '100000')])
 deps.feeRate = async () => { throw new Error('Must not replace explicit fee rate') }
 const rate = { numerator: 15001n, denominator: 10000n }
 const prepared = await prepareBitcoin({ ...input, feeRate: rate }, deps)
 expect(prepared.observations?.feeRate).toEqual(rate)
 await expect(checkBitcoinPrepared(prepared, deps)).resolves.toBeUndefined()
})
it.each(['amount', 'script_pubkey'] as const)('rejects a changed selected %s at both check boundaries', async field => {
 let coins = [coin('a', '100000')]
 const deps = dependencies(async () => coins)
 const prepared = await prepareBitcoin(input, deps)
 coins = [field === 'amount' ? { ...coins[0]!, amount: '99999' } : { ...coins[0]!, script_pubkey: `0014${'22'.repeat(20)}` }]
 for (const check of [checkBitcoinPrepared, checkBitcoinSendable]) await expect(check(prepared, deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
})
it('prepares the two-input exact maximum in either explicit order', async () => {
 const deps = dependencies(async () => [coin('a', '100000'), { ...coin('b', '50000'), vout: 1 }])
 const maximum = await maximumBitcoin({ ...input, recipient: address }, deps)
 expect(maximum).toMatchObject({ state: 'ready', principal: { balanceBase: '150000', maximumBase: '149822' }, fee: { reserveBase: '178' } })
 if (maximum.state !== 'ready') throw new Error('Expected ready maximum')
 for (const selectedOutpoints of [maximum.chosenOutpoints, [...maximum.chosenOutpoints].reverse()]) {
  const prepared = await prepareBitcoin({ ...input, selectedOutpoints, action: { ...input.action, amount: '149822' } }, deps)
  expect(prepared.parameters.action).toMatchObject({ amount: '149822', change: '0' })
  expect(prepared.parameters.action.inputs.map(c => `${c.txid}:${c.vout}`)).toEqual(selectedOutpoints)
  await expect(checkBitcoinPrepared(prepared, deps)).resolves.toBeUndefined()
  await expect(checkBitcoinSendable(prepared, deps)).resolves.toBeUndefined()
 }
})
it('limits maximum to the selected subset and distinguishes complete zero from unavailable reads', async () => {
 const deps = dependencies(async () => [coin('a', '100000'), coin('b', '50000')])
 const request = { ...input, recipient: address }
 expect(await maximumBitcoin({ ...request, selectedOutpoints: [`${'b'.repeat(64)}:0`] }, deps)).toMatchObject({ state: 'ready', principal: { balanceBase: '50000', maximumBase: '49890' } })
 deps.readUtxos = async () => []
 expect(await maximumBitcoin(request, deps)).toMatchObject({ state: 'unavailable', reason: 'dust', funds: { balanceBase: '0' } })
 deps.readUtxos = async () => { throw new BitcoinUtxoUnavailableError() }
 expect(await maximumBitcoin(request, deps)).toEqual({ state: 'unavailable', reason: 'unavailable-balance' })
})
it('retains known selected funds on estimate failure and propagates access errors', async () => {
 const deps = dependencies(async () => [coin('a', '100000'), coin('b', '50000')])
 deps.feeRate = async () => { throw new Error('Unavailable') }
 expect(await maximumBitcoin({ ...input, recipient: address, selectedOutpoints: [`${'b'.repeat(64)}:0`] }, deps)).toMatchObject({ state: 'unavailable', reason: 'unavailable-estimate', funds: { balanceBase: '50000' } })
 const denied = new Error('denied')
 deps.readUtxos = async () => { throw denied }
 await expect(maximumBitcoin({ ...input, recipient: address }, { ...deps, isAccessError: error => error === denied })).rejects.toBe(denied)
})
it('detects replaced RPC and UTXO sources independently', async () => {
 const deps = dependencies(async () => [coin()]), prepared = await prepareBitcoin(input, deps)
 for (const changed of [{ sourceId: 'other' }, { utxoSourceId: 'other' }]) await expect(checkBitcoinPrepared(prepared, { ...deps, ...changed })).rejects.toMatchObject({ code: 'prerequisite-failed' })
})
it('propagates cancellation after an external read', async () => {
 let current = true
 const deps = dependencies(async () => { current = false; return [coin()] })
 await expect(prepareBitcoin(input, deps, { isCurrent: () => current })).rejects.toMatchObject({ name: 'AbortError' })
})
it.each(['prepare', 'maximum-inputs', 'maximum-fee'] as const)('preserves access denial when %s becomes stale during the read', async boundary => {
 let current = true
 const denied = new Error('denied')
 const deps = dependencies(async () => [coin()])
 deps.isAccessError = error => error === denied
 const reject = async () => { current = false; throw denied }
 if (boundary === 'maximum-fee') deps.feeRate = reject
 else deps.readUtxos = reject
 const options = { isCurrent: () => current }
 const result = boundary === 'prepare'
  ? prepareBitcoin(input, deps, options)
  : maximumBitcoin({ ...input, recipient: address }, deps, options)
 await expect(result).rejects.toBe(denied)
})
it('inspects ordered generic outputs without running transfer selection', async () => {
 const deps = dependencies(async () => [coin('a', '10000')])
 const parameters = { family: 'bitcoin' as const, action: { kind: 'transaction' as const, version: 2, lock_time: 10, inputs: [{ ...coin(), sequence: 123 }].map(({ confirmation: _, ...input }) => input), outputs: [{ amount: '9000', script_pubkey: script }, { amount: '0', script_pubkey: '6a01ab' }] } }
 const before = structuredClone(parameters)
 deps.feeRate = async () => { throw new Error('No transfer estimate for full transaction') }
 await expect(inspectBitcoinParameters({ chainGid, sourceAddress: address, parameters }, deps)).resolves.toMatchObject({ inputSum: '10000', feeBase: '1000' })
 expect(parameters).toEqual(before)
})
