import { describe, expect, it } from 'vitest'
import { prepareEvm, checkEvmPrepared, inspectEvmParameters } from './prepare.js'
import { createEvmRpc, EvmRpcError } from './rpc.js'
import { node, input, chain, source, sponsor, to, delegate } from './evm-test.fixtures.js'
import { INGREDIENT_VECTORS, hexToBase64 } from './evm-ingredient.fixtures.js'
import { signedRevocation } from './revocation.fixtures.js'
const self = { mode: 'self' as const }
describe('portable EVM preparation', () => {
 it('derives pending nonce, exact recommendation and 5/4 gas headroom', async () => {
  const { deps } = node()
  const prepared = await prepareEvm(input(), deps)
  expect(prepared.parameters.action).toMatchObject({ kind: 'transfer', amount: '1000000000000000000', payment: { mode: 'self', nonce: '1', gas_limit: '26250', max_fee_per_gas: '67', max_priority_fee_per_gas: '3' } })
  expect(prepared.observations).toMatchObject({ sourceId: 'test-rpc', observedAt: 123456, gas: { source: 'estimate', estimate: '21000', limit: '26250' }, maximumFeeBase: '1758750' })
 })
 it.each([['0x1', '2'], ['0x2', '3'], ['0x3', '4'], ['0x4', '5']])('rounds gas headroom upward for %s', async (estimate, limit) => {
  const { deps } = node({ eth_estimateGas: estimate })
  expect((await prepareEvm(input(), deps)).observations?.gas?.limit).toBe(limit)
 })
 it('owns the draft before the first await and recursively freezes the result', async () => {
  const { deps } = node()
  const draft = { chainGid: chain, sourceAddress: source, action: { kind: 'transfer' as const, to, amount: '1000000000000000000', payment: self } }
  const preparing = prepareEvm(draft, deps)
  draft.action.amount = '2'
  const prepared = await preparing
  expect(prepared.parameters.action).toMatchObject({ amount: '1000000000000000000' })
  expect(Object.isFrozen(prepared.parameters.action)).toBe(true)
  expect(Object.isFrozen(prepared.observations?.gas)).toBe(true)
 })
 it('never shortcuts a pending estimate when gas is explicit', async () => {
  const { deps } = node()
  let release!: (value: string) => void
  deps.rpc.estimate = () => new Promise(resolve => { release = resolve })
  let settled = false
  const promise = prepareEvm(input({ action: { kind: 'transfer', to, amount: '1', payment: { mode: 'self', gas_limit: '30000' } } }), deps).then(value => { settled = true; return value })
  for (let i = 0; i < 20 && !release; i++) await Promise.resolve()
  expect(settled).toBe(false)
  release('21000')
  expect((await promise).parameters.action).toMatchObject({ payment: { gas_limit: '30000' } })
 })
 it.each(['revert', 'malformed'] as const)('does not bypass %s estimate with manual gas', async kind => {
  const { deps } = node()
  deps.rpc.estimate = async () => { throw new EvmRpcError(kind, 'private upstream data') }
  await expect(prepareEvm(input({ action: { kind: 'transfer', to, amount: '1', payment: { mode: 'self', gas_limit: '30000' } } }), deps)).rejects.toMatchObject({ code: kind === 'revert' ? 'prerequisite-failed' : 'source-unavailable' })
 })
 it.each(['network', 'timeout', 'http', 'unsupported', 'rpc'] as const)('records the admitted unavailable %s estimate with explicit gas', async kind => {
  const { deps } = node()
  deps.rpc.estimate = async () => { throw new EvmRpcError(kind, 'private upstream data') }
  const prepared = await prepareEvm(input({ action: { kind: 'transfer', to, amount: '1', payment: { mode: 'self', gas_limit: '30000' } } }), deps)
  expect(prepared.observations?.gas).toEqual({ source: 'manual', headroom: '5/4', limit: '30000', estimateFailure: kind })
  expect(JSON.stringify(prepared)).not.toContain('private upstream data')
 })
 it('requires paired fees and checks explicit nonce instead of replacing it', async () => {
  const { deps } = node()
  await expect(prepareEvm(input({ action: { kind: 'transfer', to, amount: '1', payment: { mode: 'self', max_fee_per_gas: '10' } } }), deps)).rejects.toMatchObject({ code: 'invalid-input' })
  await expect(prepareEvm(input({ action: { kind: 'transfer', to, amount: '1', payment: { mode: 'self', nonce: '2' } } }), deps)).rejects.toMatchObject({ code: 'prerequisite-failed', details: { reason: 'state-changed' } })
 })
 it.each(['0', '-1', '1.1', (1n << 256n).toString()])('rejects invalid positive transfer principal %s', async amount => {
  await expect(prepareEvm(input({ action: { kind: 'transfer', to, amount, payment: self } }), node().deps)).rejects.toMatchObject({ code: 'invalid-input' })
 })
 it('allows explicit zero approval and checks token balances only for transfer', async () => {
  const { deps, calls } = node({ eth_call: `0x${'0'.repeat(64)}` })
  const approval = await prepareEvm(input({ action: { kind: 'erc20_approve', token: to, spender: sponsor, amount: '0', payment: self } }), deps)
  expect(approval.parameters.action).toMatchObject({ amount: '0' })
  expect(calls.some(call => call.method === 'eth_call')).toBe(false)
  await expect(prepareEvm(input({ action: { kind: 'erc20_transfer', token: to, to: sponsor, amount: '1', payment: self } }), deps)).rejects.toMatchObject({ code: 'prerequisite-failed', details: { reason: 'insufficient-funds' } })
 })
 it('requires token/delegate deployed code without treating calldata as business effects', async () => {
  const { deps } = node({ eth_tokenCode: '0x' })
  await expect(prepareEvm(input({ action: { kind: 'erc20_approve', token: to, spender: sponsor, amount: '0', payment: self } }), deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
  await expect(prepareEvm(input({ action: { kind: 'contract_call', to, value: '0', data: '0x', payment: self } }), deps)).resolves.toMatchObject({ parameters: { action: { data: '0x' } } })
 })
 it('derives first-use sponsored authorization and preserves an explicit valid one', async () => {
  const { deps } = node()
  const payment = { mode: 'sponsored' as const, sponsor, delegate_nonce: '0', authorization: { delegate: delegate.address, account_nonce: '1' } }
  const prepared = await prepareEvm(input({ action: { kind: 'transfer', to, amount: '1', payment } }), deps)
  expect(prepared.parameters.action).toMatchObject({ payment })
  const invalid = { ...payment, authorization: { ...payment.authorization, account_nonce: '2' } }
  await expect(prepareEvm(input({ action: { kind: 'transfer', to, amount: '1', payment: invalid } }), deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
 })
 it('omits derived authorization for an installed supported delegate', async () => {
  const { deps, results } = node({ eth_getCode: `0xef0100${delegate.address.slice(2).toLowerCase()}` })
  const prepared = await prepareEvm(input({ action: { kind: 'transfer', to, amount: '1', payment: { mode: 'sponsored', sponsor } } }), deps)
  if ('payment' in prepared.parameters.action) expect(prepared.parameters.action.payment).not.toHaveProperty('authorization')
  results.eth_getTransactionCount = '0x2'
  await expect(checkEvmPrepared(prepared, deps)).resolves.toBeUndefined()
 })
 it('preserves revocation and gas-only sponsor-envelope account roles', async () => {
  const revoked = await prepareEvm(input({ action: { kind: 'delegation' } }), node({ eth_getCode: `0xef0100${delegate.address.slice(2).toLowerCase()}` }).deps)
  expect(revoked.parameters.action).toEqual({ kind: 'delegation', account_nonce: '1' })
  const { deps } = node()
  const envelope = await prepareEvm(input({ sourceAddress: sponsor, action: { kind: 'sponsor_envelope', to: source, ingredient: hexToBase64(INGREDIENT_VECTORS.firstTransferHex), payment: self } }), deps)
  expect(envelope.sourceAddress).toBe(sponsor)
  expect(envelope.parameters.action).toMatchObject({ to: source, ingredient: hexToBase64(INGREDIENT_VECTORS.firstTransferHex) })
 })
 it('retains frozen fees during first creation but rejects changed baseline facts', async () => {
  const { deps, results, calls } = node()
  const prepared = await prepareEvm(input(), deps)
  results.eth_maxPriorityFeePerGas = '0xffff'
  calls.length = 0
  await expect(checkEvmPrepared(prepared, deps)).resolves.toBeUndefined()
  expect(calls.some(call => call.method === 'eth_maxPriorityFeePerGas')).toBe(false)
  results.eth_getCode = '0x6000'
  await expect(checkEvmPrepared(prepared, deps)).rejects.toMatchObject({ code: 'prerequisite-failed', details: { fields: ['source'] } })
 })
 it.each(['eth_getTransactionCount', 'eth_getBalance', 'eth_estimateGas'] as const)('rejects a changed reviewed %s baseline', async field => {
  const { deps, results } = node()
  const prepared = await prepareEvm(input(), deps)
  results[field] = field === 'eth_getTransactionCount' ? '0x2' : field === 'eth_estimateGas' ? '0x5300' : '0x3635c9adc5dea00001'
  await expect(checkEvmPrepared(prepared, deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
 })
 it('checks source identity and requires baseline evidence separately from pure acceptance', async () => {
  const { deps } = node()
  const prepared = await prepareEvm(input(), deps)
  await expect(checkEvmPrepared(prepared, { ...deps, sourceId: 'replacement' })).rejects.toMatchObject({ code: 'prerequisite-failed' })
  await expect(checkEvmPrepared({ ...prepared, observations: undefined }, deps)).rejects.toMatchObject({ code: 'invalid-input' })
  await expect(inspectEvmParameters({ chainGid: chain, sourceAddress: source, parameters: prepared.parameters }, deps)).resolves.toMatchObject({ accountNonce: '1' })
 })
 it('propagates recognized access errors through the adapter and preparation boundary', async () => {
  const denied = new Error('session expired'), { deps } = node()
  const isAccessError = (error: unknown) => error === denied
  const rpc = createEvmRpc('https://private.example', async () => { throw denied }, { isAccessError })
  await expect(prepareEvm(input(), { ...deps, rpc, isAccessError })).rejects.toBe(denied)
 })
 it('retains the distinct gas-only signed sponsor-delegation path', async () => {
  const revocation = signedRevocation()
  const { deps } = node({ eth_getTransactionCount: '0x2', eth_getCode: `0xef0100${delegate.address.slice(2).toLowerCase()}` })
  const prepared = await prepareEvm(input({ sourceAddress: sponsor, action: { kind: 'sponsor_delegation', to: revocation.sourceAddress, ingredient: revocation.rawTx, payment: self } }), deps)
  expect(prepared.parameters.action).toMatchObject({ kind: 'sponsor_delegation', to: revocation.sourceAddress, ingredient: revocation.rawTx })
  await expect(checkEvmPrepared(prepared, deps)).resolves.toBeUndefined()
 })
})
