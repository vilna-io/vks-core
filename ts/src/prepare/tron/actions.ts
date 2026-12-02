import type { PreparedTronAction, TronActionFee, TronActionObservations } from '../../contracts/preparation.js'
import { ActionPreparationError } from '../../contracts/preparation.js'
import { encodeTronRawData, normalizedTronParameters, type TronAction, type TronParameters } from './protocol.js'
import { freezeTron, tronAdmission, tronObservations, type TronReadOptions } from './observations.js'
import { rpcInteger } from '../../internal/rpc-json.js'
import type { TronBlock } from './rpc.js'
import { tronNative } from './native.js'
import { resolvedTronNetwork, type TronPreparationDeps, type TronPreparationInput } from './types.js'
interface SavedTronParametersInput {
  readonly chainGid: string
  readonly sourceAddress: string
  readonly parameters: Readonly<TronParameters>
}
export class TronActionReadinessError extends Error {
  constructor(readonly reason: 'principal' | 'receiver' | 'slots' | 'withdrawal' | 'balance' | 'fee-limit' | 'changed' | 'expired' | 'reference') {
    super(`Tron action unavailable: ${reason}`); this.name = 'TronActionReadinessError'
  }
}
function fail(reason: TronActionReadinessError['reason']): never {
  throw new TronActionReadinessError(reason)
}

export function tronActions(deps: TronPreparationDeps) {
const vksNetworkConfig = (chainGid: string) => resolvedTronNetwork(deps, chainGid)
const { tronOperationNetwork, readTronActionObservations } = tronObservations(deps)
const { inspectNative } = tronNative(deps)
const maxInt64 = (1n << 63n) - 1n
function energyBudget(o: TronActionObservations): { estimate: bigint; budget: bigint; limit: bigint } {
  if (o.action.kind !== 'trc20_transfer' && o.action.kind !== 'contract_call') return { estimate: 0n, budget: 0n, limit: 0n }
  if (o.action.estimatedEnergy === undefined) return { estimate: 0n, budget: 0n, limit: 0n }
  const estimate = BigInt(o.action.estimatedEnergy)
  const budget = (estimate * (10000n + BigInt(o.policy.energy.marginBps)) + 9999n) / 10000n
  const limit = budget * BigInt(o.fees.energyFee)
  if (limit <= 0n || limit > maxInt64 || limit > BigInt(o.fees.maxFeeLimit)) fail('fee-limit')
  return { estimate, budget, limit }
}
function validatePrincipal(input: TronPreparationInput, o: TronActionObservations) {
  const a = input.action
  const e = o.action
  if (a.kind !== e.kind) fail('changed')
  if ('amount' in a) {
    const amount = BigInt(rpcInteger(a.amount, 'principal', a.kind === 'trc20_transfer' ? (1n << 256n) - 1n : maxInt64))
    if (amount <= 0n || ((a.kind === 'stake' || a.kind === 'delegate_resource') && amount < 1000000n)) fail('principal')
    if (a.kind === 'unstake' && e.kind === 'unstake') {
      if (amount > BigInt(o.owner.stake[a.resource])) fail('principal')
      if (BigInt(e.availableSlots) <= 0n) fail('slots')
    }
    if (a.kind === 'delegate_resource' && e.kind === 'delegate_resource' && amount > BigInt(e.delegableSun)) fail('principal')
    if (a.kind === 'undelegate_resource' && e.kind === 'undelegate_resource' && amount > BigInt(e.availableSun)) fail('principal')
    if (a.kind === 'trc20_transfer' && e.kind === 'trc20_transfer' && amount > BigInt(e.balance)) fail('principal')
  }
  if (a.kind === 'account_create' && e.kind === 'account_create' && (e.receiverActive || a.to === input.sourceAddress)) fail('receiver')
  if ((a.kind === 'delegate_resource' || a.kind === 'undelegate_resource') && a.to === input.sourceAddress) fail('receiver')
  if (e.kind === 'withdraw_unstaked' && BigInt(e.maturedSun) <= 0n) fail('withdrawal')
}
async function calculate(input: TronPreparationInput, parameters: TronParameters, o: TronActionObservations, options: TronReadOptions): Promise<Readonly<TronActionFee>> {
  validatePrincipal(input, o)
  const energy = energyBudget(o)
  if (parameters.action.kind === 'trc20_transfer' || parameters.action.kind === 'contract_call') {
    const signed = BigInt(parameters.action.fee_limit)
    if (signed <= 0n || signed > maxInt64 || signed < energy.limit || signed > BigInt(o.fees.maxFeeLimit)) fail('fee-limit')
  }
  let raw: string
  try {
    raw = await encodeTronRawData(input.sourceAddress, parameters)
    tronAdmission(options)
  } catch (error) {
    tronAdmission(options)
    throw error
  }
  const rawBytes = raw.length / 2
  let size = BigInt(rawBytes)
  let prefix = 1
  while (size >= 128n) {
    prefix++
    size >>= 7n
  }
  const signedBytes = 1 + prefix + rawBytes + 2 + 65
  const bandwidth = BigInt(signedBytes + o.policy.bandwidth.resultReserveBytes)
  const activation = input.action.kind === 'account_create' || (o.action.kind === 'transfer' && !o.action.receiverActive)
  const resourceCost = activation ? bandwidth * BigInt(o.fees.createBandwidthRate) : bandwidth
  const stakeCovers = BigInt(o.bandwidth.stake.available) >= resourceCost
  const freeCovers = !activation && BigInt(o.bandwidth.free.available) >= resourceCost
  const fallback = activation ? BigInt(o.fees.createAccountFee) : bandwidth * BigInt(o.fees.transactionFee)
  const direct = activation ? BigInt(o.fees.createSystemFee) : 0n
  // Quotas are observations, not reservations. Reserve the free-bandwidth burn alternative.
  const energyAvailable = BigInt(o.energy.available)
  const unknownEnergy = o.action.kind === 'contract_call' && o.action.estimatedEnergy === undefined
  const explicitReserve = unknownEnergy && parameters.action.kind === 'contract_call' ? BigInt(parameters.action.fee_limit) : 0n
  const energyReserve = unknownEnergy ? explicitReserve : (energy.budget > energyAvailable ? energy.budget - energyAvailable : 0n) * BigInt(o.fees.energyFee)
  const energyEstimate = unknownEnergy ? explicitReserve : (energy.estimate > energyAvailable ? energy.estimate - energyAvailable : 0n) * BigInt(o.fees.energyFee)
  const reserve = direct + (stakeCovers ? 0n : fallback) + energyReserve
  const estimated = direct + (stakeCovers || freeCovers ? 0n : fallback) + energyEstimate
  const principal = input.action.kind === 'stake' || input.action.kind === 'transfer' ? BigInt(input.action.amount) : input.action.kind === 'contract_call' ? BigInt(input.action.value) : 0n
  if (BigInt(o.owner.balanceSun) < principal + reserve) fail('balance')
  return freezeTron({ rawBytes, signedBytes, bandwidth: String(bandwidth), resourceCost: String(resourceCost), estimatedFeeBase: String(estimated), reserveBase: String(reserve), ...(unknownEnergy ? {} : { energyEstimate: String(energy.estimate), energyBudget: String(energy.budget) }), signedFeeLimitSun: parameters.action.kind === 'trc20_transfer' || parameters.action.kind === 'contract_call' ? parameters.action.fee_limit : '0', freeBandwidthGuaranteed: false as const })
}
/** New actions only; native send retains its independent existing preparation. */
async function prepareTronAction(original: TronPreparationInput, options: TronReadOptions = {}): Promise<Readonly<PreparedTronAction>> {
  tronAdmission(options)
  const input = structuredClone(original)
  const o = await readTronActionObservations(input, options)
  tronAdmission(options)
  if (input.reference && input.expiryDurationMs !== undefined) fail('expired')
  const duration = input.expiryDurationMs ?? 3600000
  const timestamp = Number(o.block.timestamp)
  if (!input.reference && (!Number.isSafeInteger(duration) || duration <= 0 || duration > 86400000 || !Number.isSafeInteger(timestamp + duration) || timestamp + duration <= deps.now())) fail('expired')
  const action: TronAction = input.action.kind === 'trc20_transfer' || input.action.kind === 'contract_call'
    ? { ...input.action, fee_limit: input.action.fee_limit ?? energyBudget(o).limit.toString() } : { ...input.action }
  const reference = input.reference ?? { ref_block_bytes: o.block.refBlockBytes, ref_block_hash: o.block.refBlockHash, timestamp_unix_ms: timestamp, expiration_unix_ms: timestamp + duration }
  const parameters = normalizedTronParameters({ family: 'tron', action, ...reference })
  const fee = await calculate(input, parameters, o, options)
  tronAdmission(options)
  if (parameters.expiration_unix_ms <= deps.now()) fail('expired')
  const { policy } = tronOperationNetwork(input.chainGid, input.action.kind)
  if (JSON.stringify(policy) !== JSON.stringify(o.policy)) fail('changed')
  return freezeTron({ family: 'tron' as const, chainGid: input.chainGid, sourceAddress: input.sourceAddress, evidence: 'tron-action' as const, parameters, observations: o, fee })
}
/** Re-evaluate saved signed intent; never regenerate TAPOS, timestamps or fee_limit. */
async function checkTronActionBeforeWrite(original: PreparedTronAction, options: TronReadOptions = {}): Promise<Readonly<TronActionObservations>> {
  tronAdmission(options)
  const preview = structuredClone(original)
  if (!preview.observations || !preview.fee) throw new ActionPreparationError('invalid-input', { reason: 'missing-input', path: ['observations'] })
  const input: TronPreparationInput = { chainGid: preview.chainGid, sourceAddress: preview.sourceAddress, action: preview.parameters.action }
  const { policy } = tronOperationNetwork(input.chainGid, input.action.kind)
  if (preview.observations.sourceId !== deps.sourceId || JSON.stringify(preview.observations.policy) !== JSON.stringify(policy)) fail('changed')
  const parameters = normalizedTronParameters(preview.parameters)
  if (parameters.expiration_unix_ms <= deps.now()) fail('expired')
  const o = await readTronActionObservations(input, options)
  tronAdmission(options)
  await checkSavedTronReference(input.chainGid, preview.observations.sourceId, parameters, o.block, options)
  tronAdmission(options)
  const fee = await calculate(input, parameters, o, options)
  tronAdmission(options)
  if (BigInt(fee.reserveBase) > BigInt(preview.fee.reserveBase) || BigInt(fee.estimatedFeeBase) > BigInt(preview.fee.estimatedFeeBase)) fail('changed')
  if (JSON.stringify(tronOperationNetwork(input.chainGid, input.action.kind).policy) !== JSON.stringify(policy)) fail('changed')
  if (deps.now() >= parameters.expiration_unix_ms) fail('expired')
  return o
}


/** Verify the actual canonical reference, including after a head advance/reorg. */
async function checkSavedTronReference(
  chainGid: string,
  sourceId: string,
  parameters: TronParameters,
  head: TronActionObservations['block'],
  options: TronReadOptions,
) {
  if (deps.now() >= parameters.expiration_unix_ms || BigInt(head.timestamp) >= BigInt(parameters.expiration_unix_ms)) {
    fail('expired')
  }
  const current = BigInt(head.height)
  const low = BigInt(`0x${parameters.ref_block_bytes}`)
  const height = current - ((current - low + 65536n) % 65536n)
  if (height < 0n) fail('reference')
  
  const rpc = deps.rpc
  try {
    const reference = await rpc.blockAt(height.toString(), options.signal)
    tronAdmission(options)
    if (reference.refBlockBytes !== parameters.ref_block_bytes || reference.refBlockHash !== parameters.ref_block_hash) {
      fail('reference')
    }
    if (BigInt(reference.timestamp) > BigInt(parameters.timestamp_unix_ms) || BigInt(head.timestamp) < BigInt(parameters.timestamp_unix_ms)) {
      fail('reference')
    }
  } catch (error) {
    tronAdmission(options)
    throw error
  }
  const network = vksNetworkConfig(chainGid)
  if (network?.family !== 'tron' || deps.sourceId !== sourceId) fail('changed')
}

/** Retained signed intent needs no draft, preview, project or asset snapshot. */
async function checkSavedTronParameters(
  original: SavedTronParametersInput,
  options: TronReadOptions = {},
) {
  tronAdmission(options)
  const input = structuredClone(original)
  const parameters = normalizedTronParameters(input.parameters)
  const network = vksNetworkConfig(input.chainGid)
  if (network?.family !== 'tron') fail('changed')
  const sourceId = deps.sourceId
  
  const rpc = deps.rpc
  let chain: string
  let head: TronBlock
  try {
    chain = await rpc.chainId(options.signal)
    tronAdmission(options)
    if (chain !== input.chainGid) fail('changed')
    head = await rpc.block(options.signal)
    tronAdmission(options)
  } catch (error) {
    tronAdmission(options)
    throw error
  }
  await checkSavedTronReference(input.chainGid, sourceId, parameters, head, options)
  tronAdmission(options)
  if (parameters.action.kind === 'transfer') {
    const result = await inspectNative({ ...input, parameters: { ...parameters, action: parameters.action } }, options)
    tronAdmission(options)
    if (deps.now() >= parameters.expiration_unix_ms) fail('expired')
    return freezeTron({ kind: 'native' as const, ...result })
  }
  const { policy } = tronOperationNetwork(input.chainGid, parameters.action.kind)
  const action = parameters.action
  const draft: TronPreparationInput = {
    chainGid: input.chainGid,
    sourceAddress: input.sourceAddress,
    action,
  }
  const observations = await readTronActionObservations(draft, options)
  tronAdmission(options)
  const fee = await calculate(draft, parameters, observations, options)
  tronAdmission(options)
  if (JSON.stringify(tronOperationNetwork(input.chainGid, action.kind).policy) !== JSON.stringify(policy)) fail('changed')
  if (deps.now() >= parameters.expiration_unix_ms) fail('expired')
  return freezeTron({ kind: 'resource-action' as const, parameters, observations, fee, sourceId })
}

return { prepareTronAction, checkTronActionBeforeWrite, checkSavedTronParameters }
}
