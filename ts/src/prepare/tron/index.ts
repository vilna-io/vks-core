import type { TronParameters } from '../../contracts/models.js'
import type { PreparedTron, TronActionObservations, TronNativeObservations, TronNativeFee, TronActionFee, PreparationControl, TronMaximumInput, MaximumResult } from '../../contracts/preparation.js'
import { ActionPreparationError } from '../../contracts/preparation.js'
import { parseActionParameters, freezeOwned } from '../../contracts/parameters.js'
import { base58Payload } from '../../internal/base58.js'
import { tronNative } from './native.js'
import { tronActions, TronActionReadinessError } from './actions.js'
import { tronObservations, TronObservationUnavailable, tronAdmission, type TronResourceSnapshot } from './observations.js'
import type { TronPreparationDeps, TronPreparationInput } from './types.js'
export type { TronPreparationDeps, TronPreparationInput, TronDraftAction, TronAction, TronReference, TronResolvedNetwork } from './types.js'
export type { PreparedTron, TronActionObservations, TronNativeObservations, TronNativeFee, TronActionFee, TronProtocolPolicy, TronMaximumInput } from '../../contracts/preparation.js'
export type { TronReadFact, TronResourceSnapshot, TronDelegationPeers } from './observations.js'
export { encodeTronRawData, normalizedTronParameters, decodeTronTransaction, decodeTronBase64, tronHex, TRON_MAX_RAW_DATA_BYTES } from './protocol.js'
export { tronFeePreview } from './fees.js'
export { createTronRpc, validateTronRpcBase } from './rpc.js'
export type { TronRpc, TronBlock, TronNativeFees } from './rpc.js'
export { tronAddressPayload } from '../../internal/base58.js'
export interface TronInspectionInput { readonly chainGid: string; readonly sourceAddress: string; readonly parameters: TronParameters }
export type TronInspection = Readonly<{ kind: 'native'; observations: TronNativeObservations; fee: TronNativeFee }> | Readonly<{ kind: 'action'; observations: TronActionObservations; fee: TronActionFee }>
async function operation<T>(read: () => Promise<T>, deps: TronPreparationDeps, options: PreparationControl): Promise<T> {
 tronAdmission(options)
 try { const result = await read(); tronAdmission(options); return result }
 catch (error) {
  tronAdmission(options)
  if (deps.isAccessError?.(error) || error instanceof ActionPreparationError) throw error
  if (error instanceof TronActionReadinessError) {
   if (error.reason === 'expired') throw new ActionPreparationError('prerequisite-failed', { reason: 'expired' })
   if (error.reason === 'balance' || error.reason === 'principal') throw new ActionPreparationError('prerequisite-failed', { reason: 'insufficient-funds' })
   throw new ActionPreparationError('prerequisite-failed', { reason: 'state-changed', fields: [error.reason === 'reference' ? 'reference' : error.reason === 'fee-limit' ? 'fee-rate' : 'resource'] })
  }
  if (error instanceof TronObservationUnavailable) throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' })
  throw error
 }
}
async function validate(input: TronPreparationInput, options: PreparationControl) {
 tronAdmission(options)
 const invalid = (path: readonly (string | number)[]): never => { throw new ActionPreparationError('invalid-input', { reason: 'invalid-value', path }) }
 if (input.reference) {
  const ref = input.reference
  if (input.expiryDurationMs !== undefined || !/^[0-9a-f]{4}$/.test(ref.ref_block_bytes) || !/^[0-9a-f]{16}$/.test(ref.ref_block_hash) || !Number.isSafeInteger(ref.timestamp_unix_ms) || ref.timestamp_unix_ms < 0 || !Number.isSafeInteger(ref.expiration_unix_ms) || ref.expiration_unix_ms <= ref.timestamp_unix_ms || ref.expiration_unix_ms - ref.timestamp_unix_ms > 86400000) invalid(['reference'])
 }
 const action = input.action
 if ('amount' in action && (!/^[0-9]+$/.test(action.amount) || BigInt(action.amount) <= 0n || BigInt(action.amount) > (action.kind === 'trc20_transfer' ? (1n << 256n) - 1n : (1n << 63n) - 1n))) invalid(['action', 'amount'])
 if ('fee_limit' in action && action.fee_limit !== undefined && (!/^[0-9]+$/.test(action.fee_limit) || BigInt(action.fee_limit) <= 0n || BigInt(action.fee_limit) > (1n << 63n) - 1n)) invalid(['action', 'fee_limit'])
 if (action.kind === 'contract_call' && (!/^[0-9]+$/.test(action.value) || BigInt(action.value) > (1n << 63n) - 1n || !/^0x(?:[0-9a-fA-F]{2})*$/.test(action.data))) invalid(['action'])
 for (const [path, value] of [['sourceAddress', input.sourceAddress], ...('to' in action ? [['action.to', action.to]] : []), ...('token' in action ? [['action.token', action.token]] : [])]) {
  try { await base58Payload(value!, 65) } catch { invalid([path!]) }
  tronAdmission(options)
 }
}
/** Native and resource/token/call preparation share one public entry, not one fee policy. */
export async function prepareTron(input: TronPreparationInput, deps: TronPreparationDeps, options: PreparationControl = {}): Promise<PreparedTron> {
 tronAdmission(options)
 input = structuredClone(input)
 return operation(async () => {
  await validate(input, options)
  if (input.action.kind === 'transfer') return tronNative(deps).prepareTron({ ...input, action: input.action }, options)
  return tronActions(deps).prepareTronAction(input, options)
 }, deps, options)
}
export async function checkTronPrepared(prepared: PreparedTron, deps: TronPreparationDeps, options: PreparationControl = {}): Promise<void> {
 tronAdmission(options)
 prepared = structuredClone(prepared)
 await operation(async () => {
  if (prepared.evidence === 'tron-native') await tronNative(deps).checkTronPrepared(prepared, options)
  else await tronActions(deps).checkTronActionBeforeWrite(prepared, options)
 }, deps, options)
}
export async function checkTronSendable(prepared: PreparedTron, deps: TronPreparationDeps, options: PreparationControl = {}): Promise<void> {
 tronAdmission(options)
 prepared = structuredClone(prepared)
 await operation(async () => {
  if (prepared.evidence === 'tron-native') await tronNative(deps).checkTronSendable(prepared, options)
  else await tronActions(deps).checkTronActionBeforeWrite(prepared, options)
 }, deps, options)
}
export async function inspectTronParameters(input: TronInspectionInput, deps: TronPreparationDeps, options: PreparationControl = {}): Promise<TronInspection> {
 tronAdmission(options)
 input = structuredClone(input)
 const parsed = parseActionParameters(input.parameters)
 if (!parsed.ok || parsed.parameters.family !== 'tron') throw new ActionPreparationError('invalid-input', { reason: 'invalid-value', path: ['parameters'] })
 return operation(async () => {
  const result = await tronActions(deps).checkSavedTronParameters(input, options)
  if (result.kind === 'resource-action') return freezeOwned({ kind: 'action', observations: result.observations, fee: result.fee })
  return freezeOwned({ kind: 'native', fee: result.fee, observations: { sourceId: result.sourceId, observedAt: result.observedAt, fees: result.fees, resources: result.resources, senderBalance: result.senderBalance, recipientActive: result.recipientActive, blockHeight: result.blockHeight } })
 }, deps, options)
}
export async function maximumTron(input: TronMaximumInput, deps: TronPreparationDeps, options: PreparationControl = {}): Promise<MaximumResult> {
 tronAdmission(options)
 input = structuredClone(input)
 return operation(() => tronNative(deps).maximumTron(input, options), deps, options)
}
/** Resource-only read, for consumers that do not have an action draft. */
export async function readTronResourceSnapshot(input: Readonly<{ chainGid: string; sourceAddress: string }>, deps: TronPreparationDeps, options: PreparationControl = {}): Promise<Readonly<TronResourceSnapshot>> {
 tronAdmission(options)
 input = structuredClone(input)
 return operation(() => tronObservations(deps).readTronResourceSnapshot(input, options), deps, options)
}
