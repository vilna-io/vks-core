import { describe, expect, it } from 'vitest'
import { presentParameters, presentPrepared } from './prepared.js'
import type { ActionParameters } from '../contracts/models.js'
import type { PreparedEvm, PreparedBitcoin } from '../contracts/preparation.js'
import type { DisplayContext } from './types.js'
const address = '0x1111111111111111111111111111111111111111'
const to = '0x2222222222222222222222222222222222222222'
const tron = 'TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC'
const payment = { mode: 'self' as const, nonce: '1', gas_limit: '21000', max_fee_per_gas: '10', max_priority_fee_per_gas: '1' }
const context: DisplayContext = { chainGid: 'eip155:1', sourceAddress: address, assets: { 'eip155:1:native': { symbol: 'ETH', decimals: 18 } } }
const parameters: Extract<ActionParameters, { family: 'evm' }> = { family: 'evm', action: { kind: 'transfer', to, amount: '1000000000000000000', payment } }
describe('pure parameter/preparation display', () => {
 it('presents complete parameters without preparation evidence or IO', () => {
  const result = presentParameters(parameters, context)
  expect(result).toMatchObject({ ok: true, presentation: { stage: 'parameters', family: 'evm', kind: 'transfer', confirmation: { amount: { value: '1 ETH (1000000000000000000)' }, recipient: { value: to } } } })
 })
 it('preserves raw unknown-token amounts and does not fetch metadata', () => {
  const result = presentParameters({ family: 'evm', action: { kind: 'erc20_transfer', token: to, to: address, amount: '9007199254740993', payment } }, context)
  expect(result).toMatchObject({ ok: true, presentation: { warnings: [{ key: 'signing:unknownTokenShowingItsAddressAndRawAmount' }] } })
  if (result.ok) expect(result.presentation.confirmation.amount?.value).toContain('9007199254740993')
 })
 it('keeps opaque target/value/data separate from recipient and promised business amounts', () => {
  const result = presentParameters({ family: 'evm', action: { kind: 'contract_call', to, value: '0', data: '0xAbCd', payment } }, context)
  expect(result).toMatchObject({ ok: true, presentation: { summaryKey: 'signing:opaqueContractCall', confirmation: {}, warnings: [{ key: 'signing:opaqueContractCall' }, { key: 'signing:attachedValueNotTotalExposure' }] } })
  if (result.ok) expect(result.presentation.groups[0]?.fields).toEqual(expect.arrayContaining([{ label: 'signing:calldata', value: '0xAbCd', monospace: true }]))
 })
 it('includes justified manual estimate observations only at prepared stage', () => {
  const prepared: PreparedEvm = { family: 'evm', chainGid: context.chainGid, sourceAddress: address, parameters, observations: { kind: 'self', sourceId: 'one', observedAt: 1, sourceCode: '0x', payerAddress: address, payerBalance: '1000000000000000000', accountNonce: '1', gas: { source: 'manual', estimateFailure: 'unsupported', headroom: '5/4', limit: '21000' }, maximumFeeBase: '210000' } }
  const result = presentPrepared(prepared, context)
  expect(result).toMatchObject({ ok: true, presentation: { stage: 'prepared', warnings: [{ key: 'preparation:gas-estimate-failed', values: { reason: 'unsupported' } }, { key: 'preparation:manual-gas-limit' }] } })
  expect(presentPrepared({ ...prepared, observations: undefined }, context)).toMatchObject({ ok: true })
  expect(presentPrepared(prepared, { ...context, sourceAddress: to })).toMatchObject({ ok: false, error: { code: 'context-mismatch' } })
 })
 it('shows all ordered Bitcoin outputs, including repeats and OP_RETURN, without inferring change', () => {
  const sourceScript = '0014' + '11'.repeat(20)
  const value: Extract<ActionParameters, { family: 'bitcoin' }> = { family: 'bitcoin', action: { kind: 'transaction', version: 2, lock_time: 9, inputs: [{ txid: 'a'.repeat(64), vout: 0, amount: '10000', script_pubkey: sourceScript, sequence: 42 }], outputs: [{ amount: '1000', script_pubkey: sourceScript }, { amount: '0', script_pubkey: '6a01ab' }, { amount: '1000', script_pubkey: sourceScript }] } }
  const prepared: PreparedBitcoin = { family: 'bitcoin', chainGid: 'bip122:000000000019d6689c085ae165831e93', sourceAddress: 'source', parameters: value }
  const result = presentPrepared(prepared, { chainGid: prepared.chainGid, assets: {}, sourceAddress: 'source' })
  expect(result.ok).toBe(true)
  if (result.ok) {
   const outputs = result.presentation.groups.filter(group => group.label === 'signing:outputs')
   expect(outputs).toHaveLength(3)
   expect(outputs[1]?.fields).toContainEqual({ label: 'signing:script', value: '6a01ab', monospace: true })
   expect(result.presentation.groups.some(group => group.label === 'signing:change')).toBe(false)
   expect(result.presentation.warnings).toContainEqual({ key: 'signing:bitcoinInputAmountsNotNetworkVerified' })
  }
 })
 it.each(['account_create', 'stake', 'unstake', 'withdraw_unstaked', 'delegate_resource', 'undelegate_resource', 'trc20_transfer'] as const)('retains transparent Tron %s presentation', kind => {
  const action = kind === 'account_create' ? { kind, to: tron } : kind === 'withdraw_unstaked' ? { kind } : kind === 'trc20_transfer' ? { kind, token: tron, to: tron, amount: '1', fee_limit: '100000' } : kind === 'delegate_resource' || kind === 'undelegate_resource' ? { kind, resource: 'energy' as const, to: tron, amount: '1000000' } : { kind, resource: 'energy' as const, amount: '1000000' }
  const result = presentParameters({ family: 'tron', ref_block_bytes: '1234', ref_block_hash: '0123456789abcdef', timestamp_unix_ms: 1, expiration_unix_ms: 2, action }, { chainGid: 'tron:728126428', assets: {}, sourceAddress: tron })
  expect(result).toMatchObject({ ok: true, presentation: { kind } })
 })
})
