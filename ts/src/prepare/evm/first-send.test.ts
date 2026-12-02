import { describe, expect, it } from 'vitest'
import { prepareEvm, checkEvmSendable } from './prepare.js'
import { node, input, source, sponsor, to } from './evm-test.fixtures.js'
import { INGREDIENT_VECTORS, hexToBase64 } from './evm-ingredient.fixtures.js'
describe('immutable EVM send feasibility', () => {
 it('does not request a new recommendation or estimate before sending', async () => {
  const { deps, calls, results } = node()
  const prepared = await prepareEvm(input(), deps)
  calls.length = 0
  results.eth_maxPriorityFeePerGas = '0xffff'
  await expect(checkEvmSendable(prepared, deps)).resolves.toBeUndefined()
  expect(calls.some(call => ['eth_maxPriorityFeePerGas', 'eth_estimateGas'].includes(call.method))).toBe(false)
 })
 it.each([{ eth_getTransactionCount: '0x2' }, { eth_getBalance: '0x0' }, { eth_feeHistory: { baseFeePerGas: ['0x10', '0x44'] } }, { eth_getCode: '0x6000' }])('refuses lost immutable prerequisites %#', async change => {
  const { deps, results } = node()
  const prepared = await prepareEvm(input(), deps)
  Object.assign(results, change)
  await expect(checkEvmSendable(prepared, deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
 })
 it('counts explicit call native value, but never invents token effects', async () => {
  const { deps, results } = node()
  const prepared = await prepareEvm(input({ action: { kind: 'contract_call', to, value: '10', data: '0xa9059cbb', payment: { mode: 'self' } } }), deps)
  results.eth_getBalance = `0x${(1758750n + 9n).toString(16)}`
  await expect(checkEvmSendable(prepared, deps)).rejects.toMatchObject({ details: { reason: 'insufficient-funds', required: '1758760' } })
  results.eth_getBalance = `0x${(1758750n + 10n).toString(16)}`
  await expect(checkEvmSendable(prepared, deps)).resolves.toBeUndefined()
 })
 it('checks token code and holdings for transfer while allowing explicit zero approval', async () => {
  const { deps, results } = node()
  const transfer = await prepareEvm(input({ action: { kind: 'erc20_transfer', token: to, to: sponsor, amount: '1', payment: { mode: 'self' } } }), deps)
  const approval = await prepareEvm(input({ action: { kind: 'erc20_approve', token: to, spender: sponsor, amount: '0', payment: { mode: 'self' } } }), deps)
  results.eth_call = `0x${'0'.repeat(64)}`
  await expect(checkEvmSendable(transfer, deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
  await expect(checkEvmSendable(approval, deps)).resolves.toBeUndefined()
  results.eth_tokenCode = '0x'
  await expect(checkEvmSendable(approval, deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
 })
 it('binds envelope authorization and delegate nonce without rebuilding it', async () => {
  const { deps, results } = node()
  const prepared = await prepareEvm(input({ sourceAddress: sponsor, action: { kind: 'sponsor_envelope', to: source, ingredient: hexToBase64(INGREDIENT_VECTORS.firstTransferHex), payment: { mode: 'self' } } }), deps)
  await expect(checkEvmSendable(prepared, deps)).resolves.toBeUndefined()
  results.eth_getStorageAt = '0x' + '0'.repeat(63) + '1'
  await expect(checkEvmSendable(prepared, deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
 })
 it('retires stale reads as cancellation and detects source replacement', async () => {
  const { deps } = node()
  const prepared = await prepareEvm(input(), deps)
  await expect(checkEvmSendable(prepared, { ...deps, sourceId: 'other' })).rejects.toMatchObject({ code: 'prerequisite-failed' })
  let checks = 0
  await expect(checkEvmSendable(prepared, deps, { isCurrent: () => ++checks < 2 })).rejects.toMatchObject({ name: 'AbortError' })
 })
})
