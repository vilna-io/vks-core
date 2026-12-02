import { describe, it, expect } from 'vitest'
import { Psbt } from 'bitcoinjs-lib'
import { convertTronRaw } from './conversion.js'
import { encodeTronRawData } from '../../prepare/tron/index.js'
import { convertEvmCall, convertBitcoinPsbt } from './conversion.js'
import { requestQuote, requestRoutes } from './read.js'
import type { LifiReadDeps, LifiSwapRequest } from './types.js'
import { readAllowance, UINT256_MAX } from './allowance.js'
import { prepareSwap } from './prepare.js'
const source = `0x${'11'.repeat(20)}`, target = `0x${'22'.repeat(20)}`
const request: LifiSwapRequest = { from: { assetId: 'eip155:1/slip44:60', address: source, amount: '100' }, to: { assetId: 'eip155:56/slip44:60', address: target }, slippageBps: 50 }
const deps: LifiReadDeps = {
 resolveAsset: async assetId => ({ assetId, chainGid: assetId.split('/')[0]!, family: 'evm', providerChainId: assetId.startsWith('eip155:1/') ? 1 : 56, providerTokenAddress: '0x0000000000000000000000000000000000000000', kind: 'native' }),
 validateAddress: async () => true,
 getQuote: async () => { throw { code: 1002 } }, getRoutes: async () => ({ routes: [] }), getStepTransaction: async step => step,
}
describe('LI.FI authoritative boundaries', () => {
 it('classifies application 1002 only, preserving authorization and cancellation', async () => {
  expect(await requestQuote(request, deps)).toEqual({ status: 'no-route' })
  for (const failure of [{ status: 404 }, { status: 401 }, new DOMException('cancelled', 'AbortError')]) {
   await expect(requestQuote(request, { ...deps, getQuote: async () => { throw failure } })).rejects.toBe(failure)
  }
 })
 it('preserves exact EVM call and rejects unknown execution fields and envelope types', () => {
  const tx = { from: source, chainId: 1, to: target, value: '0x0a', data: '0xabcdef' }
  expect(convertEvmCall(tx, source, 1)).toEqual({ to: target, value: '10', data: '0xabcdef' })
  expect(() => convertEvmCall({ ...tx, authorizationList: [] }, source, 1)).toThrow()
  expect(() => convertEvmCall({ ...tx, type: '0x0' }, source, 1)).toThrow()
  expect(() => convertEvmCall({ ...tx, from: target }, source, 1)).toThrow()
 })
 it('does not accept arbitrary bytes as a Bitcoin PSBT', async () => {
  await expect(convertBitcoinPsbt('00', 'bip122:000000000019d6689c085ae165831e93', 'invalid')).rejects.toThrow()
 })
 it('retains Bitcoin unsigned version, locktime, sequence and every ordered output', async () => {
  const script = Uint8Array.from([0, 20, ...new Array<number>(20).fill(1)])
  const psbt = new Psbt()
  psbt.setVersion(1).setLocktime(123)
  psbt.addInput({ hash: '11'.repeat(32), index: 4, sequence: 42, witnessUtxo: { script, value: 10000n } })
  psbt.addOutput({ script: Uint8Array.from([0x6a, 1, 1]), value: 0n })
  psbt.addOutput({ script, value: 9000n })
  const address = psbt.txOutputs[1]!.address!
  const parameters = await convertBitcoinPsbt(psbt.toBase64(), 'bip122:000000000019d6689c085ae165831e93', address)
  expect(parameters.action).toMatchObject({ kind: 'transaction', version: 1, lock_time: 123, inputs: [{ sequence: 42, vout: 4, amount: '10000' }], outputs: [{ amount: '0', script_pubkey: '6a0101' }, { amount: '9000' }] })
  psbt.updateInput(0, { sighashType: 2 })
  await expect(convertBitcoinPsbt(psbt.toBase64(), 'bip122:000000000019d6689c085ae165831e93', address)).rejects.toThrow()
 })
 it('preserves long Tron raw data and rejects unknown fields and conflicting values', async () => {
  const owner = 'TJRabPrwbZy45sbavfcjinPJC18kjpRTv8'
  const parameters = { family: 'tron' as const, ref_block_bytes: 'abcd', ref_block_hash: '12'.repeat(8), timestamp_unix_ms: 1700000000000, expiration_unix_ms: 1700003600000, action: { kind: 'contract_call' as const, to: owner, value: '0', data: `0x${'ab'.repeat(900)}`, fee_limit: '100000000' } }
  const data = await encodeTronRawData(owner, parameters)
  expect(await convertTronRaw({ from: owner, chainId: 728126428, data }, owner, 728126428)).toEqual(parameters)
  await expect(convertTronRaw({ data: `${data}900101` }, owner, 728126428)).rejects.toThrow()
  await expect(convertTronRaw({ data, value: '1' }, owner, 728126428)).rejects.toThrow()
 })
 it('rejects altered request identities and returns current estimates from the selected step', async () => {
  const token = (chainId: number) => ({ chainId, address: '0x0000000000000000000000000000000000000000', decimals: 18, symbol: 'ETH', name: 'native' })
  const step = { id: 'selected', type: 'lifi', tool: 'bridge', action: { fromChainId: 1, toChainId: 56, fromToken: token(1), toToken: token(56), fromAmount: '100', fromAddress: source, toAddress: target }, estimate: { toAmount: '90', toAmountMin: '80' } }
  const quote = await requestQuote(request, { ...deps, getQuote: async () => step })
  if (quote.status !== 'available') throw new Error('Expected proposal')
  expect(quote.proposal.conditions).toEqual({ expectedAmount: '90', minimumAmount: '80' })
  for (const action of [{ ...step.action, fromAmount: '101' }, { ...step.action, toAddress: source }]) await expect(requestQuote(request, { ...deps, getQuote: async () => ({ ...step, action }) })).rejects.toMatchObject({ code: 'identity-mismatch' })
  let selected: unknown
  await expect(prepareSwap({ request, proposal: quote.proposal, context: {} }, { ...deps, getStepTransaction: async input => { selected = input; return { ...step, estimate: { toAmount: '85', toAmountMin: '70' }, transactionRequest: { from: source, chainId: 1, to: target, value: '0', data: '0x' } } }, getRoutes: async () => { throw new Error('Must not fetch another route') } })).rejects.toMatchObject({ code: 'invalid-input' })
  const prepared = await prepareSwap({ request, proposal: quote.proposal, context: { payment: { mode: 'self', nonce: '7', gas_limit: '50000', max_fee_per_gas: '20', max_priority_fee_per_gas: '2' } } }, { ...deps, evm: { chainGid: 'eip155:1', sourceId: 'fixture', now: () => 1700000000000, rpc: { chainId: async () => 'eip155:1', nonce: async () => '7', code: async () => '0x', storage: async () => '0', balance: async () => '1000000000', tokenBalance: async () => '1000000000', estimate: async () => '21000', fees: async () => ({ max_fee_per_gas: '10', max_priority_fee_per_gas: '1' }), baseFee: async () => '1' } }, getStepTransaction: async input => { selected = input; return { ...step, estimate: { toAmount: '85', toAmountMin: '70' }, transactionRequest: { from: source, chainId: 1, to: target, value: '0', data: '0x' } } }, getRoutes: async () => { throw new Error('Must not fetch another route') } })
  expect(prepared.proposal.conditions).toMatchObject({ expectedAmount: '85', minimumAmount: '70' })
  expect(prepared.prepared.parameters.action).toMatchObject({ kind: 'contract_call', to: target, value: '0', data: '0x', payment: { mode: 'self', nonce: '7', gas_limit: '50000', max_fee_per_gas: '20', max_priority_fee_per_gas: '2' } })
  expect(selected).toMatchObject({ id: 'selected' })
 })
 it('rejects oversized permission data without treating unavailable as zero', async () => {
  const input = { family: 'evm' as const, chainGid: 'eip155:1', token: target, owner: source, spender: target }
  await expect(readAllowance(input, { readTokenAllowance: async () => (BigInt(UINT256_MAX) + 1n).toString() })).rejects.toMatchObject({ code: 'invalid-response' })
  const error = new Error('provider unavailable')
  await expect(readAllowance(input, { readTokenAllowance: async () => { throw error } })).rejects.toBe(error)
 })
})
