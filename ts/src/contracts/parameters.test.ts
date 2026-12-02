import { describe, expect, it } from 'vitest'
import { readActionParameters, sameActionParameters } from './parameters.js'
import type { ActionParameters } from './models.js'
const address = '0x1234567890abcdef1234567890abcdef12345678'
const tron = 'T' + 'A'.repeat(33)
const payment = { mode: 'self', nonce: '0', gas_limit: '21000', max_fee_per_gas: '100', max_priority_fee_per_gas: '1' } as const
const evmActions = [
 { kind: 'transfer', to: address, amount: '100000000000000001', payment },
 { kind: 'erc20_transfer', token: address, to: address, amount: '1', payment },
 { kind: 'erc20_approve', token: address, spender: address, amount: '0', payment },
 { kind: 'delegation', account_nonce: '0' },
 { kind: 'sponsor_envelope', to: address, ingredient: 'ingredient', payment },
 { kind: 'sponsor_delegation', to: address, ingredient: 'ingredient', payment },
] as const
const header = { family: 'tron', ref_block_bytes: 'abcd', ref_block_hash: '0123456789abcdef', timestamp_unix_ms: 1, expiration_unix_ms: 2 } as const
const tronActions = [
 { kind: 'transfer', to: tron, amount: '1' },
 { kind: 'trc20_transfer', token: tron, to: tron, amount: '100000000000000001', fee_limit: '100' },
 { kind: 'account_create', to: tron },
 { kind: 'stake', resource: 'energy', amount: '1' },
 { kind: 'unstake', resource: 'bandwidth', amount: '1' },
 { kind: 'delegate_resource', to: tron, resource: 'energy', amount: '1' },
 { kind: 'undelegate_resource', to: tron, resource: 'bandwidth', amount: '1' },
 { kind: 'withdraw_unstaked' },
] as const
const bitcoin = { family: 'bitcoin', action: { kind: 'transfer', to: 'destination', amount: '1000', inputs: [{ txid: 'a'.repeat(64), vout: 0, amount: '2000', script_pubkey: '0014' }] } } satisfies Extract<ActionParameters, { family: 'bitcoin' }>
const variants: ActionParameters[] = [...evmActions.map(action => ({ family: 'evm' as const, action })), ...tronActions.map(action => ({ ...header, action })), bitcoin]
describe('response parameter boundary', () => {
 it.each(variants)('reads complete $family $action.kind exactly', value => {
  expect(readActionParameters(value)).toEqual(value)
  expect(sameActionParameters(value, value)).toBe(true)
 })
 it.each(variants)('rejects absent required action fields for $family $action.kind', value => {
  for (const field of Object.keys(value.action)) {
   const action = Object.fromEntries(Object.entries(value.action).filter(([key]) => key !== field))
   expect(readActionParameters({ ...value, action }), field).toBeNull()
  }
 })
 it('requires every Tron reference/timestamp field', () => {
  const complete = { ...header, action: tronActions[0] }
  for (const field of Object.keys(header)) {
   expect(readActionParameters(Object.fromEntries(Object.entries(complete).filter(([key]) => key !== field))), field).toBeNull()
  }
 })
 it.each([
  { family: 'tron', action: evmActions[0] },
  { family: 'evm', action: tronActions[3] },
  { family: 'bitcoin', action: { kind: 'stake' } },
  { family: 'future', action: { kind: 'transfer' } },
  { family: 'evm', action: { kind: 'transfer', to: address, amount: '1' } },
  { ...header, action: { kind: 'trc20_transfer', to: tron, token: tron, amount: '1' } },
  { ...bitcoin, action: { ...bitcoin.action, inputs: [] } },
 ])('rejects unknown/incomplete variant %#', value => expect(readActionParameters(value)).toBeNull())
 it('strips response extensions and unsigned withdrawal amount', () => {
  const approved = { ...header, action: { kind: 'withdraw_unstaked' as const } }
  const actual = { ...approved, future: true, action: { ...approved.action, amount: '999999999999999999' } }
  expect(readActionParameters(actual)).toEqual(approved)
  expect(sameActionParameters(actual, approved)).toBe(true)
 })
 it('compares EVM casing without mutating approved parameters', () => {
  const approved = { family: 'evm' as const, action: evmActions[0] }
  expect(sameActionParameters({ ...approved, action: { ...approved.action, to: address.toUpperCase().replace('0X', '0x') } }, approved)).toBe(true)
  expect(approved.action).toEqual(evmActions[0])
  expect(sameActionParameters({ ...approved, action: { ...approved.action, amount: '100000000000000002' } }, approved)).toBe(false)
 })
 it('equates omitted and zero Bitcoin change only on parsed copies', () => {
  expect(sameActionParameters({ ...bitcoin, action: { ...bitcoin.action, change: '0' } }, bitcoin)).toBe(true)
  expect(sameActionParameters({ ...bitcoin, action: { ...bitcoin.action, change: '1' } }, bitcoin)).toBe(false)
  expect(bitcoin.action).not.toHaveProperty('change')
 })
 it('reads complete sponsored authorization without rounding integers', () => {
  const value = { family: 'evm', action: { ...evmActions[0], payment: { mode: 'sponsored', sponsor: address, delegate_nonce: '9007199254740993', authorization: { delegate: address, account_nonce: '9007199254740994' } } } }
  expect(readActionParameters(value)).toEqual(value)
 })
 it('rejects out-of-range and malformed integers', () => {
  for (const amount of ['-1', '1e18', '1.0', (1n << 256n).toString()]) expect(readActionParameters({ family: 'evm', action: { ...evmActions[0], amount } })).toBeNull()
 })
})
