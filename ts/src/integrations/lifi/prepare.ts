import { prepareEvm } from '../../prepare/evm/index.js'
import { prepareTron } from '../../prepare/tron/index.js'
import { bitcoinAddressScript } from '../../prepare/bitcoin/index.js'
import { freezeOwned } from '../../contracts/parameters.js'
import type { LifiOptions, LifiPreparationDeps, LifiSwapPreparationInput, PreparedLifiSwap } from './types.js'
import { convertBitcoinPsbt, convertEvmCall, convertTronRaw, closed, quantity } from './conversion.js'
import { fail, guard, object, proposal, resolveRequest } from './read.js'
export async function prepareSwap(input: LifiSwapPreparationInput, deps: LifiPreparationDeps, options: LifiOptions = {}): Promise<PreparedLifiSwap> {
 input = structuredClone(input)
 const { from, to } = await resolveRequest(input.request, deps, options)
 const selected = proposal(input.proposal.mode, input.request, input.proposal.step, from, to, input.proposal.routeId)
 // Revalidate original stored request too: the caller may not silently repurpose a proposal.
 const original = input.proposal.request
 if (original.from.assetId !== input.request.from.assetId || original.from.address !== input.request.from.address || original.from.amount !== input.request.from.amount || original.to.assetId !== input.request.to.assetId || original.to.address !== input.request.to.address || original.slippageBps !== input.request.slippageBps) fail('identity-mismatch', 'Selected proposal belongs to another request')
 const raw = await deps.getStepTransaction(structuredClone(selected.step), options.signal); guard(options)
 const updated = proposal(selected.mode, input.request, raw, from, to, selected.routeId)
 if (updated.step.id !== selected.step.id || updated.tool !== selected.tool) fail('identity-mismatch', 'Provider replaced selected step')
 const tx = object(updated.step.transactionRequest)
 if (from.family === 'evm') {
  if (!deps.evm || !input.context.payment) fail('invalid-input', 'Explicit EVM payment and dependencies required')
  const call = convertEvmCall(tx, input.request.from.address, from.providerChainId)
  const prepared = await prepareEvm({ chainGid: from.chainGid, sourceAddress: input.request.from.address, action: { kind: 'contract_call', ...call, payment: input.context.payment } }, deps.evm, options)
  return freezeOwned({ proposal: updated, prepared })
 }
 if (from.family === 'tron') {
  if (!deps.tron) fail('invalid-input', 'Tron preparation dependencies required')
  const parameters = await convertTronRaw(tx, input.request.from.address, from.providerChainId)
  const prepared = await prepareTron({ chainGid: from.chainGid, sourceAddress: input.request.from.address, action: parameters.action, reference: { ref_block_bytes: parameters.ref_block_bytes, ref_block_hash: parameters.ref_block_hash, timestamp_unix_ms: parameters.timestamp_unix_ms, expiration_unix_ms: parameters.expiration_unix_ms } }, deps.tron, options)
  return freezeOwned({ proposal: updated, prepared })
 }
 closed(tx, ['from', 'to', 'chainId', 'value', 'data'])
 if (tx.from !== undefined && tx.from !== input.request.from.address || tx.chainId !== undefined && tx.chainId !== from.providerChainId) fail('identity-mismatch', 'Bitcoin source or chain mismatch')
 if (!input.context.addressFormat || typeof tx.data !== 'string') fail('invalid-input', 'Bitcoin address format and PSBT required')
 const parameters = await convertBitcoinPsbt(tx.data, from.chainGid, input.request.from.address)
 // Bitcoin value is provider request metadata, not an output amount. The PSBT is authoritative.
 if (tx.value !== undefined) quantity(tx.value)
 if (tx.to !== undefined) {
  if (typeof tx.to !== 'string') fail('invalid-response', 'Invalid Bitcoin transaction destination')
  let script: string
  try { script = await bitcoinAddressScript(tx.to, from.chainGid) } catch { fail('invalid-response', 'Invalid Bitcoin transaction destination') }
  if (!parameters.action.outputs.some(output => output.script_pubkey === script)) fail('identity-mismatch', 'Bitcoin destination absent from PSBT outputs')
 }
 if (!['p2wpkh', 'p2sh'].includes(input.context.addressFormat) || parameters.action.inputs.some(coin => input.context.addressFormat === 'p2wpkh' ? !coin.script_pubkey.startsWith('0014') : !coin.script_pubkey.startsWith('a914'))) fail('identity-mismatch', 'Bitcoin input does not match explicit address format')
 guard(options)
 return freezeOwned({ proposal: updated, prepared: { family: 'bitcoin', chainGid: from.chainGid, sourceAddress: input.request.from.address, parameters } })
}
