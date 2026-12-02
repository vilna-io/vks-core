import { describe, expect, it } from 'vitest'
import { prepareTron, maximumTron, checkTronPrepared, checkTronSendable, inspectTronParameters } from './index.js'
import type { TronPreparationDeps, TronPreparationInput } from './types.js'
const source = 'TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC'
const to = 'TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE'
const chainGid = 'tron:728126428'
const input: TronPreparationInput = { chainGid, sourceAddress: source, action: { kind: 'transfer', to, amount: '1000000' }, expiryDurationMs: 60000 }
function node() {
 const state = { now: 1700000000000, balance: '1000000000', active: true, receiverActive: true, fees: { transactionFee: '1000', createAccountFee: '100000', createSystemFee: '1000000', createBandwidthRate: '1' }, resources: { stake: '0', free: '0' }, block: { height: '4660', timestamp: '1700000000000', refBlockBytes: '1234', refBlockHash: '0123456789abcdef' }, referenceHash: '0123456789abcdef', identity: chainGid }
 const deps: TronPreparationDeps = { network: { family: 'tron', chainGid, nativeAssetGid: `${chainGid}/slip44:195` }, sourceId: 'rpc', now: () => state.now, rpc: {
  read: async () => { throw new Error('Native transfer must not use resource-action algorithm') },
  chainId: async () => state.identity,
  block: async () => ({ ...state.block }),
  blockAt: async height => ({ ...state.block, height, refBlockBytes: BigInt(height).toString(16).padStart(4, '0').slice(-4), refBlockHash: state.referenceHash }),
  account: async address => address === source ? { active: state.active, balance: state.balance } : { active: state.receiverActive, balance: '0' },
  fees: async () => ({ ...state.fees }), resources: async () => ({ ...state.resources }),
 } }
 return { deps, state }
}
describe('portable Tron native preparation', () => {
 it('retains native fee policy and independent source binding without UI metadata', async () => {
  const { deps } = node(), result = await prepareTron(input, deps)
  expect(result).toMatchObject({ family: 'tron', evidence: 'tron-native', chainGid, sourceAddress: source, parameters: { action: input.action, timestamp_unix_ms: 1700000000000, expiration_unix_ms: 1700000060000 }, observations: { sourceId: 'rpc', senderBalance: '1000000000', recipientActive: true } })
  expect(result.fee).toMatchObject({ feeCap: false })
  expect(Object.isFrozen(result.observations)).toBe(true)
  expect(Object.isFrozen(result.parameters.action)).toBe(true)
 })
 it('owns observation snapshots without freezing adapter caches', async () => {
  const { deps, state } = node()
  const cached = { ...deps, rpc: { ...deps.rpc, fees: async () => state.fees, resources: async () => state.resources } }
  const prepared = await prepareTron(input, cached)
  state.resources.stake = '9'
  state.fees.transactionFee = '2000'
  expect(prepared).toMatchObject({ observations: { fees: { transactionFee: '1000' }, resources: { stake: '0' } } })
 })
 it('preserves complete explicit reference/time values without refreshing them', async () => {
  const { deps } = node()
  const reference = { ref_block_bytes: '1233', ref_block_hash: 'aabbccddeeff0011', timestamp_unix_ms: 1699999999000, expiration_unix_ms: 1700000010000 }
  const result = await prepareTron({ chainGid, sourceAddress: source, action: input.action, reference }, deps)
  expect(result.parameters).toMatchObject(reference)
  await expect(prepareTron({ ...input, reference }, deps)).rejects.toMatchObject({ code: 'invalid-input' })
 })
 it('checks an explicit older canonical reference without replacing it with the observed head', async () => {
  const { deps } = node()
  const reference = { ref_block_bytes: '1233', ref_block_hash: '0123456789abcdef', timestamp_unix_ms: 1700000000000, expiration_unix_ms: 1700000060000 }
  const prepared = await prepareTron({ chainGid, sourceAddress: source, action: input.action, reference }, deps)
  await expect(checkTronPrepared(prepared, deps)).resolves.toBeUndefined()
  await expect(checkTronSendable(prepared, deps)).resolves.toBeUndefined()
  expect(prepared.parameters).toMatchObject(reference)
 })
 it.each([0, -1, 86400001, 1.1, Number.MAX_SAFE_INTEGER])('rejects an invalid explicit duration %s', async duration => {
  await expect(prepareTron({ ...input, expiryDurationMs: duration }, node().deps)).rejects.toMatchObject({ code: 'invalid-input' })
 })
 it('keeps the one-hour default and accepts the explicit 24-hour bound', async () => {
  const { deps } = node()
  for (const [duration, expected] of [[undefined, 3600000], [86400000, 86400000]] as const) {
   const result = await prepareTron({ ...input, expiryDurationMs: duration }, deps)
   expect(result.parameters.expiration_unix_ms - result.parameters.timestamp_unix_ms).toBe(expected)
  }
 })
 it('binds the copied input before asynchronous address checks', async () => {
  const { deps } = node(), draft = { ...input, action: { kind: 'transfer' as const, to, amount: '1000000' } }
  const preparing = prepareTron(draft, deps)
  draft.action.amount = '999999'
  expect((await preparing).parameters.action).toMatchObject({ amount: '1000000' })
 })
 it.each(['prepared', 'sendable'] as const)('rejects expense/reserve increase at %s even with ample balance', async boundary => {
  const { deps, state } = node()
  state.resources.stake = '10000'
  const prepared = await prepareTron(input, deps)
  state.resources.stake = '0'
  const check = boundary === 'prepared' ? checkTronPrepared : checkTronSendable
  await expect(check(prepared, deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
 })
 it('rejects reserve-only growth while free resources keep estimated expense zero', async () => {
  const { deps, state } = node()
  state.resources.stake = '10000'; state.resources.free = '10000'
  const prepared = await prepareTron(input, deps)
  expect(prepared.fee.estimatedFeeBase).toBe('0')
  state.fees.transactionFee = '2000'
  const current = await prepareTron(input, deps)
  expect(current.fee.estimatedFeeBase).toBe('0')
  expect(BigInt(current.fee.reserveBase)).toBeGreaterThan(BigInt(prepared.fee.reserveBase))
  await expect(checkTronSendable(prepared, deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
 })
 it('allows resource recovery at send but requires unchanged baseline before first creation', async () => {
  const { deps, state } = node(), prepared = await prepareTron(input, deps)
  state.resources.stake = '10000'
  await expect(checkTronSendable(prepared, deps)).resolves.toBeUndefined()
  await expect(checkTronPrepared(prepared, deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
 })
 it('allows sufficient balance changes at send, not at the first-creation baseline', async () => {
  const { deps, state } = node(), prepared = await prepareTron(input, deps)
  state.balance = '999999999'
  await expect(checkTronSendable(prepared, deps)).resolves.toBeUndefined()
  await expect(checkTronPrepared(prepared, deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
  state.balance = '1'
  await expect(checkTronSendable(prepared, deps)).rejects.toMatchObject({ details: { reason: 'insufficient-funds' } })
 })
 it.each(['clock', 'node', 'reference', 'source'] as const)('rejects an expired or replaced %s fact', async kind => {
  const { deps, state } = node(), prepared = await prepareTron(input, deps)
  if (kind === 'clock') state.now = prepared.parameters.expiration_unix_ms
  if (kind === 'node') state.block.timestamp = String(prepared.parameters.expiration_unix_ms)
  if (kind === 'reference') state.block.refBlockHash = 'aabbccddeeff0011'
  await expect(checkTronSendable(prepared, kind === 'source' ? { ...deps, sourceId: 'new-source' } : deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
 })
 it('keeps frozen parameters across a valid head advance', async () => {
  const { deps, state } = node(), prepared = await prepareTron(input, deps), parameters = structuredClone(prepared.parameters)
  state.block.height = '4661'; state.block.refBlockBytes = '1235'
  await expect(checkTronSendable(prepared, deps)).resolves.toBeUndefined()
  expect(prepared.parameters).toEqual(parameters)
 })
 it('checks saved native parameters without draft, asset or baseline and does not claim old consent', async () => {
  const { deps } = node(), prepared = await prepareTron(input, deps)
  await expect(inspectTronParameters({ chainGid, sourceAddress: source, parameters: prepared.parameters }, deps)).resolves.toMatchObject({ kind: 'native', observations: { senderBalance: '1000000000', blockHeight: '4660' } })
 })
 it('retires stale reads and preserves recognized access failures', async () => {
  const { deps } = node()
  let current = true
  deps.rpc.chainId = async () => { current = false; return chainGid }
  await expect(prepareTron(input, deps, { isCurrent: () => current })).rejects.toMatchObject({ name: 'AbortError' })
  const denied = new Error('denied')
  deps.rpc.chainId = async () => { throw denied }
  await expect(prepareTron(input, { ...deps, isAccessError: error => error === denied })).rejects.toBe(denied)
 })
})
describe('Tron native maximum', () => {
 it('uses amount-free input and a conservative fee reserve', async () => {
  const { deps } = node()
  const maximum = await maximumTron({ chainGid, sourceAddress: source, recipient: to }, deps)
  expect(maximum.state).toBe('ready')
  if (maximum.state !== 'ready' || maximum.fee.state !== 'estimated') throw new Error('Expected estimated maximum')
  expect(BigInt(maximum.principal.maximumBase) + BigInt(maximum.fee.reserveBase)).toBe(1000000000n)
  expect(await prepareTron({ ...input, action: { kind: 'transfer', to, amount: maximum.principal.maximumBase } }, deps)).toMatchObject({ parameters: { action: { amount: maximum.principal.maximumBase } } })
 })
 it('retains known zero, but never invents missing balances as zero', async () => {
  const { deps, state } = node()
  state.balance = '0'
  expect(await maximumTron({ chainGid, sourceAddress: source, recipient: to }, deps)).toMatchObject({ state: 'unavailable', funds: { balanceBase: '0' } })
  state.active = false
  expect(await maximumTron({ chainGid, sourceAddress: source, recipient: to }, deps)).toEqual({ state: 'unavailable', reason: 'unavailable-balance' })
 })
 it('does not turn access failures or cancellation into unavailable funds', async () => {
  const { deps } = node(), denied = new Error('denied')
  deps.rpc.account = async () => { throw denied }
  await expect(maximumTron({ chainGid, sourceAddress: source, recipient: to }, { ...deps, isAccessError: error => error === denied })).rejects.toBe(denied)
  await expect(maximumTron({ chainGid, sourceAddress: source, recipient: to }, deps, { isCurrent: () => false })).rejects.toMatchObject({ name: 'AbortError' })
 })
})
