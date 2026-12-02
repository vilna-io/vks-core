import { readFileSync } from 'node:fs'
import { describe, it, expect } from 'vitest'
import { convertTronRaw } from './conversion.js'
import { requestQuote } from './read.js'
import { prepareSwap } from './prepare.js'
import { tronAddressPayload } from '../../prepare/tron/index.js'
import type { LifiReadDeps, LifiSwapRequest } from './types.js'
const captured = (name: string) => JSON.parse(readFileSync(new URL(`./fixtures/${name}-step.json`, import.meta.url), 'utf8'))
describe('actual LI.FI unsigned envelopes', () => {
 it('binds visible Tron addresses to the serialized owner and contract', async () => {
  const step = captured('tron'), tx = step.transactionRequest
  const parameters = await convertTronRaw(tx, step.action.fromAddress, 728126428)
  expect(parameters.action).toMatchObject({ kind: 'contract_call', to: 'TU3ymitEKCWQFtASkEeHaPb8NfZcJtCHLt', value: '0', fee_limit: '150000000' })
  const hidden = structuredClone(tx), value = hidden.customData.tronTransaction.raw_data.contract[0].parameter.value
  hidden.customData.tronTransaction.visible = false
  value.owner_address = await tronAddressPayload(step.action.fromAddress)
  value.contract_address = await tronAddressPayload(tx.to)
  expect(await convertTronRaw(hidden, step.action.fromAddress, 728126428)).toEqual(parameters)
  tx.customData.tronTransaction.raw_data.contract[0].parameter.value.owner_address = 'TJRabPrwbZy45sbavfcjinPJC18kjpRTv8'
  await expect(convertTronRaw(tx, step.action.fromAddress, 728126428)).rejects.toMatchObject({ code: 'identity-mismatch' })
 })
 it('preserves Bitcoin PSBT outputs and fee instead of constructing outputs from value metadata', async () => {
  const step = captured('bitcoin')
  const source = 'bip122:000000000019d6689c085ae165831e93/slip44:0', destination = 'eip155:1/slip44:60'
  const request: LifiSwapRequest = { from: { assetId: source, address: step.action.fromAddress, amount: step.action.fromAmount }, to: { assetId: destination, address: step.action.toAddress }, slippageBps: 50 }
  const deps: LifiReadDeps = {
   resolveAsset: async id => id === source ? { assetId: id, chainGid: source.split('/')[0]!, family: 'bitcoin', providerChainId: 20000000000001, providerTokenAddress: 'bitcoin', kind: 'native' } : { assetId: id, chainGid: 'eip155:1', family: 'evm', providerChainId: 1, providerTokenAddress: step.action.toToken.address, kind: 'native' },
   validateAddress: async () => true, getQuote: async () => step, getRoutes: async () => ({ routes: [] }), getStepTransaction: async () => step,
  }
  const quote = await requestQuote(request, deps)
  if (quote.status !== 'available') throw new Error('Expected captured proposal')
  const input = { request, proposal: quote.proposal, context: { addressFormat: 'p2wpkh' } }
  const result = await prepareSwap(input, deps)
  const parameters = result.prepared.parameters
  if (parameters.family !== 'bitcoin' || parameters.action.kind !== 'transaction') throw new Error('Expected complete Bitcoin transaction')
  expect(parameters.action.outputs.map(output => output.amount)).toEqual(['77051', '0', '763706', '294'])
  expect(parameters.action.inputs.reduce((sum, coin) => sum + BigInt(coin.amount), 0n) - parameters.action.outputs.reduce((sum, output) => sum + BigInt(output.amount), 0n)).toBe(322n)
  expect(result.proposal.step.transactionRequest?.value).toBe('77244')
  const changed = structuredClone(step)
  changed.transactionRequest.to = '1111111111111111111114oLvT2'
  await expect(prepareSwap(input, { ...deps, getStepTransaction: async () => changed })).rejects.toMatchObject({ code: 'identity-mismatch' })
  changed.executionType = 'message'
  await expect(requestQuote(request, { ...deps, getQuote: async () => changed })).rejects.toMatchObject({ code: 'unsupported-format' })
 })
})
