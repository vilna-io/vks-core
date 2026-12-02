import type { TronParameters } from '../../contracts/models.js'
import { ActionPreparationError, type MaximumResult, type MaximumFunds, type PreparedTronNative, type PreparationControl, type TronMaximumInput } from '../../contracts/preparation.js'
import { freezeOwned } from '../../contracts/parameters.js'
import { base58Payload } from '../../internal/base58.js'
import { rpcInteger } from '../../internal/rpc-json.js'
import { encodeTronRawData } from './protocol.js'
import { tronFeePreview } from './fees.js'
import { resolvedTronNetwork, type TronPreparationDeps, type TronNativePreparationInput, type TronReference } from './types.js'
export function tronNative(deps: TronPreparationDeps) {
function guard(options: PreparationControl) {
 options.signal?.throwIfAborted()
 if (options.isCurrent && !options.isCurrent()) throw new DOMException('Preparation superseded', 'AbortError')
}
function changed(fields: readonly ('network' | 'source' | 'balance' | 'reference' | 'expiry' | 'fee-rate' | 'resource')[]): never { throw new ActionPreparationError('prerequisite-failed', { reason: 'state-changed', fields }) }
function network(chainGid: string) {
 const config = resolvedTronNetwork(deps, chainGid)
 if (!config) throw new ActionPreparationError('invalid-input', { reason: 'network-mismatch', expected: chainGid, actual: deps.network.chainGid })
 return config
}
function validate(input: TronNativePreparationInput) {
 network(input.chainGid)
 if (input.action.kind !== 'transfer' || rpcInteger(input.action.amount, 'amount') === '0') throw new ActionPreparationError('invalid-input', { reason: 'invalid-value', path: ['action', 'amount'] })
 if (input.reference && input.expiryDurationMs !== undefined) throw new ActionPreparationError('invalid-input', { reason: 'invalid-value', path: ['expiryDurationMs'] })
}
function checkedReference(block: { refBlockBytes: string; refBlockHash: string; timestamp: string }, duration = 3600000): TronReference {
 const timestamp = Number(block.timestamp)
 if (!Number.isSafeInteger(duration) || duration <= 0 || duration > 86400000 || !Number.isSafeInteger(timestamp + duration) || timestamp + duration <= deps.now()) throw new ActionPreparationError('invalid-input', { reason: 'expired' })
 return { ref_block_bytes: block.refBlockBytes, ref_block_hash: block.refBlockHash, timestamp_unix_ms: timestamp, expiration_unix_ms: timestamp + duration }
}
async function observe(input: TronNativePreparationInput, options: PreparationControl) {
 validate(input)
 const rpc = deps.rpc
 const chain = await rpc.chainId(options.signal)
 guard(options)
 if (chain !== input.chainGid) changed(['network'])
 const [fees, resources, sender, receiver] = await Promise.all([rpc.fees(options.signal), rpc.resources(input.sourceAddress, options.signal), rpc.account(input.sourceAddress, options.signal), rpc.account(input.action.to, options.signal)])
 guard(options)
 if (!sender.active) changed(['source'])
 const block = await rpc.block(options.signal)
 guard(options)
 return { fees: { transactionFee: fees.transactionFee, createAccountFee: fees.createAccountFee, createSystemFee: fees.createSystemFee, createBandwidthRate: fees.createBandwidthRate }, resources: { stake: resources.stake, free: resources.free }, sender, receiver, block }
}
async function prepareTron(input: TronNativePreparationInput, options: PreparationControl = {}): Promise<PreparedTronNative> {
 guard(options)
 input = structuredClone(input)
 validate(input)
 await Promise.all([base58Payload(input.sourceAddress, 65), base58Payload(input.action.to, 65)])
 guard(options)
 const state = await observe(input, options)
 const reference = input.reference ?? checkedReference(state.block, input.expiryDurationMs)
 const parameters = { family: 'tron' as const, ...reference, action: input.action }
 const raw = await encodeTronRawData(input.sourceAddress, parameters)
 guard(options)
 const fee = tronFeePreview(raw.length / 2, state.fees, state.resources, !state.receiver.active)
 if (BigInt(state.sender.balance) < BigInt(input.action.amount) + BigInt(fee.reserveBase)) throw new ActionPreparationError('prerequisite-failed', { reason: 'insufficient-funds', available: state.sender.balance, required: (BigInt(input.action.amount) + BigInt(fee.reserveBase)).toString() })
 if (parameters.expiration_unix_ms <= deps.now()) throw new ActionPreparationError('prerequisite-failed', { reason: 'expired' })
 return freezeOwned({ family: 'tron', chainGid: input.chainGid, sourceAddress: input.sourceAddress, evidence: 'tron-native', parameters, observations: { sourceId: deps.sourceId, observedAt: deps.now(), fees: state.fees, resources: state.resources, senderBalance: state.sender.balance, recipientActive: state.receiver.active, blockHeight: state.block.height }, fee })
}
async function checkReference(preview: PreparedTronNative, head: { height: string; timestamp: string; refBlockBytes: string; refBlockHash: string }, options: PreparationControl) {
 const p = preview.parameters
 if (deps.now() >= p.expiration_unix_ms || BigInt(head.timestamp) >= BigInt(p.expiration_unix_ms)) throw new ActionPreparationError('prerequisite-failed', { reason: 'expired' })
 const height = BigInt(head.height) - BigInt(preview.observations.blockHeight)
 if (height < 0n || height >= 65536n) changed(['reference'])
 const low = BigInt(`0x${p.ref_block_bytes}`), current = BigInt(head.height)
 const referenceHeight = current - ((current - low + 65536n) % 65536n)
 if (referenceHeight === current && (head.refBlockBytes !== p.ref_block_bytes || head.refBlockHash !== p.ref_block_hash)) changed(['reference'])
 if (referenceHeight < 0n) changed(['reference'])
 const reference = await deps.rpc.blockAt(referenceHeight.toString(), options.signal)
 guard(options)
 if (reference.refBlockBytes !== p.ref_block_bytes || reference.refBlockHash !== p.ref_block_hash || BigInt(reference.timestamp) > BigInt(p.timestamp_unix_ms) || BigInt(head.timestamp) < BigInt(p.timestamp_unix_ms)) changed(['reference'])
}
async function checkNative(preview: PreparedTronNative, strict: boolean, options: PreparationControl) {
 guard(options)
 preview = structuredClone(preview)
 if (!preview.observations || !preview.fee) throw new ActionPreparationError('invalid-input', { reason: 'missing-input', path: ['observations'] })
 if (preview.observations.sourceId !== deps.sourceId) changed(['network'])
 const state = await observe({ chainGid: preview.chainGid, sourceAddress: preview.sourceAddress, action: preview.parameters.action }, options)
 await checkReference(preview, state.block, options)
 guard(options)
 const fee = tronFeePreview(preview.fee.rawBytes, state.fees, state.resources, !state.receiver.active)
 if (BigInt(fee.estimatedFeeBase) > BigInt(preview.fee.estimatedFeeBase) || BigInt(fee.reserveBase) > BigInt(preview.fee.reserveBase)) changed(['fee-rate', 'resource'])
 if (BigInt(state.sender.balance) < BigInt(preview.parameters.action.amount) + BigInt(fee.reserveBase)) throw new ActionPreparationError('prerequisite-failed', { reason: 'insufficient-funds' })
 if (strict) {
  const before = preview.observations
  if (state.sender.balance !== before.senderBalance) changed(['balance'])
  if (state.receiver.active !== before.recipientActive || state.resources.stake !== before.resources.stake || state.resources.free !== before.resources.free) changed(['resource'])
  for (const key of ['transactionFee', 'createAccountFee', 'createSystemFee', 'createBandwidthRate'] as const) if (state.fees[key] !== before.fees[key]) changed(['fee-rate'])
 }
 guard(options)
 if (deps.now() >= preview.parameters.expiration_unix_ms) throw new ActionPreparationError('prerequisite-failed', { reason: 'expired' })
}
async function checkTronPrepared(preview: PreparedTronNative, options: PreparationControl = {}): Promise<void> { await checkNative(preview, true, options) }
async function checkTronSendable(preview: PreparedTronNative, options: PreparationControl = {}): Promise<void> { await checkNative(preview, false, options) }
async function inspectNative(input: { chainGid: string; sourceAddress: string; parameters: TronParameters & { action: Extract<TronParameters['action'], { kind: 'transfer' }> } }, options: PreparationControl = {}) {
 guard(options)
 input = structuredClone(input)
 const parameters = input.parameters
 const state = await observe({ chainGid: input.chainGid, sourceAddress: input.sourceAddress, action: parameters.action }, options)
 const raw = await encodeTronRawData(input.sourceAddress, parameters)
 guard(options)
 const fee = tronFeePreview(raw.length / 2, state.fees, state.resources, !state.receiver.active)
 if (BigInt(state.sender.balance) < BigInt(parameters.action.amount) + BigInt(fee.reserveBase)) throw new ActionPreparationError('prerequisite-failed', { reason: 'insufficient-funds' })
 return freezeOwned({ parameters, sourceId: deps.sourceId, observedAt: deps.now(), fee, resources: state.resources, fees: state.fees, senderBalance: state.sender.balance, recipientActive: state.receiver.active, blockHeight: state.block.height })
}
async function maximumTron(request: TronMaximumInput, options: PreparationControl = {}): Promise<MaximumResult> {
 guard(options)
 request = structuredClone(request)
 const unavailable = (reason: 'stale-context' | 'unavailable-balance' | 'unavailable-estimate' | 'insufficient-fee', funds?: MaximumFunds): MaximumResult => freezeOwned(reason === 'unavailable-balance' ? { state: 'unavailable', reason } : { state: 'unavailable', reason, ...(funds ? { funds } : {}) })
 if (!resolvedTronNetwork(deps, request.chainGid)) return unavailable('stale-context')
 let funds: MaximumFunds | undefined
 try {
  await base58Payload(request.sourceAddress, 65)
  guard(options)
  if (await deps.rpc.chainId(options.signal) !== request.chainGid) return unavailable('unavailable-balance')
  guard(options)
  const sender = await deps.rpc.account(request.sourceAddress, options.signal)
  guard(options)
  if (!sender.active) return unavailable('unavailable-balance')
  funds = { assetGid: deps.network.nativeAssetGid, balanceBase: sender.balance }
  if (!request.recipient) return unavailable('unavailable-estimate', funds)
  await base58Payload(request.recipient, 65)
  guard(options)
  const [fees, resources, receiver, block] = await Promise.all([deps.rpc.fees(options.signal), deps.rpc.resources(request.sourceAddress, options.signal), deps.rpc.account(request.recipient, options.signal), deps.rpc.block(options.signal)])
  guard(options)
  const reference = checkedReference(block, request.expiryDurationMs)
  const upperRaw = await encodeTronRawData(request.sourceAddress, { family: 'tron', ...reference, action: { kind: 'transfer', to: request.recipient, amount: sender.balance } })
  guard(options)
  const reserve = tronFeePreview(upperRaw.length / 2, fees, resources, !receiver.active)
  const maximum = BigInt(sender.balance) - BigInt(reserve.reserveBase)
  if (maximum <= 0n) return unavailable('insufficient-fee', funds)
  const candidateRaw = await encodeTronRawData(request.sourceAddress, { family: 'tron', ...reference, action: { kind: 'transfer', to: request.recipient, amount: maximum.toString() } })
  guard(options)
  if (BigInt(tronFeePreview(candidateRaw.length / 2, fees, resources, !receiver.active).reserveBase) > BigInt(reserve.reserveBase)) return unavailable('unavailable-estimate', funds)
  return freezeOwned({ state: 'ready', principal: { ...funds, maximumBase: maximum.toString() }, fee: { state: 'estimated', assetGid: deps.network.nativeAssetGid, reserveBase: reserve.reserveBase } })
 } catch (error) {
  guard(options)
  if (deps.isAccessError?.(error) || (error instanceof Error && error.name === 'AbortError')) throw error
  return funds ? unavailable('unavailable-estimate', funds) : unavailable('unavailable-balance')
 }
}
return { prepareTron, maximumTron, checkTronPrepared, checkTronSendable, inspectNative }
}
