import type { EvmParameters } from '../../contracts/models.js'
import type { PreparationControl, PreparedEvm, EvmPreparationObservations, EvmGasObservation, EvmMaximumInput, MaximumResult, MaximumFunds, MaximumUnavailableReason } from '../../contracts/preparation.js'
import type { EvmObservationFacts } from '../../contracts/preparation.js'
import { ActionPreparationError } from '../../contracts/preparation.js'
import { freezeOwned, parseActionParameters, sameActionParameters } from '../../contracts/parameters.js'
import { evmAddress, EvmRpcError, type EvmEstimateCall, type EvmRpc } from './rpc.js'
import { decodeIngredient, handleOpsCalldata } from './codec.js'
import { inspectIngredient, type EvmDelegate } from './ingredient.js'
import { encodedTransferCall, quantity } from './call.js'
export type { PreparedEvm, EvmPreparationObservations, EvmGasObservation } from '../../contracts/preparation.js'
type Action = EvmParameters['action']
type Payment = Extract<Action, { kind: 'transfer' }>['payment']
type SelfPayment = Extract<Payment, { mode: 'self' }>
export type EvmDraftPayment = Readonly<{ mode: 'self'; nonce?: string; gas_limit?: string; max_fee_per_gas?: string; max_priority_fee_per_gas?: string }> | Readonly<{ mode: 'sponsored'; sponsor: string; delegate_nonce?: string; authorization?: Readonly<{ delegate: string; account_nonce: string }> }>
export type EvmDraftAction =
 | Readonly<{ kind: 'transfer'; to: string; amount: string; payment: EvmDraftPayment }>
 | Readonly<{ kind: 'erc20_transfer'; token: string; to: string; amount: string; payment: EvmDraftPayment }>
 | Readonly<{ kind: 'erc20_approve'; token: string; spender: string; amount: string; payment: EvmDraftPayment }>
 | Readonly<{ kind: 'contract_call'; to: string; value: string; data: string; payment: EvmDraftPayment }>
 | Readonly<{ kind: 'delegation'; account_nonce?: string }>
 | Readonly<{ kind: 'sponsor_envelope'; to: string; ingredient: string; payment: Extract<EvmDraftPayment, { mode: 'self' }> }>
 | Readonly<{ kind: 'sponsor_delegation'; to: string; ingredient: string; payment: Extract<EvmDraftPayment, { mode: 'self' }> }>
export interface EvmPreparationInput { readonly chainGid: string; readonly sourceAddress: string; readonly action: EvmDraftAction }
export interface EvmPreparationDeps {
 readonly chainGid: string
 readonly sourceId: string
 readonly rpc: Pick<EvmRpc, 'chainId' | 'nonce' | 'code' | 'storage' | 'balance' | 'tokenBalance' | 'estimate' | 'fees' | 'baseFee'>
 readonly delegate?: EvmDelegate
 now(): number
 isAccessError?(error: unknown): boolean
}
export interface EvmInspectionInput { readonly chainGid: string; readonly sourceAddress: string; readonly parameters: EvmParameters }
export interface EvmMaximumDeps extends Omit<EvmPreparationDeps, 'now' | 'sourceId'> { readonly nativeAssetGid?: string }
export type EvmSendableDeps = Omit<EvmPreparationDeps, 'now'>
export const ZERO_EVM_ADDRESS = `0x${'0'.repeat(40)}`
const MAX_COUNTER = (1n << 63n) - 1n
const MAX_VALUE = (1n << 256n) - 1n
function guard(options: PreparationControl) {
 options.signal?.throwIfAborted()
 if (options.isCurrent && !options.isCurrent()) throw new DOMException('Preparation superseded', 'AbortError')
}
function invalid(path: readonly (string | number)[]): never { throw new ActionPreparationError('invalid-input', { reason: 'invalid-value', path }) }
function changed(fields: readonly ('network' | 'source' | 'payer' | 'nonce' | 'balance' | 'asset' | 'ingredient' | 'gas' | 'fee-rate')[]): never { throw new ActionPreparationError('prerequisite-failed', { reason: 'state-changed', fields }) }
function decimal(value: string, maximum: bigint, path: readonly (string | number)[]) {
 if (!/^[0-9]+$/.test(value) || BigInt(value) > maximum) invalid(path)
 return value
}
function marker(address: string) { return `0xef0100${address.slice(2).toLowerCase()}` }
async function read<T>(operation: () => Promise<T>, deps: Pick<EvmPreparationDeps, 'isAccessError'>, options: PreparationControl): Promise<T> {
 guard(options)
 try { const result = await operation(); guard(options); return result }
 catch (error) {
  guard(options)
  if (deps.isAccessError?.(error) || !(error instanceof EvmRpcError)) throw error
  const reason = error.kind === 'revert' ? 'reverted' : error.kind === 'timeout' ? 'timeout' : error.kind === 'network' ? 'network' : error.kind === 'malformed' ? 'invalid-response' : 'rpc-error'
  throw new ActionPreparationError(error.kind === 'revert' ? 'prerequisite-failed' : 'source-unavailable', { reason })
 }
}
async function gasFor(call: EvmEstimateCall, manual: string | undefined, deps: EvmPreparationDeps, options: PreparationControl): Promise<EvmGasObservation> {
 guard(options)
 let estimate: string | undefined, estimateFailure: EvmRpcError['kind'] | undefined
 try { estimate = await deps.rpc.estimate(call, options.signal) }
 catch (error) {
  guard(options)
  if (deps.isAccessError?.(error) || !(error instanceof EvmRpcError)) throw error
  if (!manual || error.kind === 'revert' || error.kind === 'malformed') {
   const reason = error.kind === 'revert' ? 'reverted' : error.kind === 'malformed' ? 'invalid-response' : error.kind === 'timeout' ? 'timeout' : error.kind === 'network' ? 'network' : 'rpc-error'
   throw new ActionPreparationError(error.kind === 'revert' ? 'prerequisite-failed' : 'source-unavailable', { reason, stage: 'gas-estimate', category: error.kind })
  }
  estimateFailure = error.kind
 }
 guard(options)
 if (estimate !== undefined && (!/^[0-9]+$/.test(estimate) || BigInt(estimate) <= 0n || BigInt(estimate) > MAX_COUNTER)) throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response', stage: 'gas-estimate', category: 'malformed' })
 const limit = manual ?? ((BigInt(estimate!) * 5n + 3n) / 4n).toString()
 if (BigInt(decimal(limit, MAX_COUNTER, ['action', 'payment', 'gas_limit'])) === 0n) invalid(['action', 'payment', 'gas_limit'])
 return { source: manual === undefined ? 'estimate' : 'manual', ...(estimate === undefined ? {} : { estimate }), headroom: '5/4', limit, ...(estimateFailure === undefined ? {} : { estimateFailure }) }
}
function validateInput(input: EvmPreparationInput, deps: EvmPreparationDeps) {
 if (!/^eip155:[1-9][0-9]*$/.test(input.chainGid) || input.chainGid !== deps.chainGid) throw new ActionPreparationError('invalid-input', { reason: 'network-mismatch', expected: input.chainGid, actual: deps.chainGid })
 try { evmAddress(input.sourceAddress) } catch { invalid(['sourceAddress']) }
 const action = input.action
 if ('to' in action) { try { evmAddress(action.to) } catch { invalid(['action', 'to']) } }
 if ('spender' in action) { try { evmAddress(action.spender) } catch { invalid(['action', 'spender']) } }
 if ('token' in action) { try { evmAddress(action.token) } catch { invalid(['action', 'token']) } }
 if ('amount' in action) {
  decimal(action.amount, MAX_VALUE, ['action', 'amount'])
  if (action.kind !== 'erc20_approve' && BigInt(action.amount) === 0n) invalid(['action', 'amount'])
 }
 if (action.kind === 'contract_call') {
  decimal(action.value, MAX_VALUE, ['action', 'value'])
  if (!/^0x(?:[0-9a-fA-F]{2})*$/.test(action.data)) invalid(['action', 'data'])
 }
 if ('payment' in action && action.payment.mode === 'self') {
  const p = action.payment
  if ((p.max_fee_per_gas === undefined) !== (p.max_priority_fee_per_gas === undefined)) invalid(['action', 'payment'])
  if (p.nonce !== undefined) decimal(p.nonce, MAX_COUNTER, ['action', 'payment', 'nonce'])
  if (p.gas_limit !== undefined && BigInt(decimal(p.gas_limit, MAX_COUNTER, ['action', 'payment', 'gas_limit'])) === 0n) invalid(['action', 'payment', 'gas_limit'])
  if (p.max_fee_per_gas !== undefined && p.max_priority_fee_per_gas !== undefined) {
   decimal(p.max_fee_per_gas, MAX_VALUE, ['action', 'payment', 'max_fee_per_gas'])
   decimal(p.max_priority_fee_per_gas, MAX_VALUE, ['action', 'payment', 'max_priority_fee_per_gas'])
   if (BigInt(p.max_priority_fee_per_gas) > BigInt(p.max_fee_per_gas)) invalid(['action', 'payment'])
  }
 }
}
/** Derive missing technical values, preserving all explicit values and the call bytes. */
export async function prepareEvm(input: EvmPreparationInput, deps: EvmPreparationDeps, options: PreparationControl = {}): Promise<PreparedEvm> {
 guard(options)
 input = structuredClone(input)
 validateInput(input, deps)
 const action = input.action, rpc = deps.rpc
 const envelope = action.kind === 'sponsor_envelope' || action.kind === 'sponsor_delegation'
 const sponsored = 'payment' in action && action.payment.mode === 'sponsored'
 const delegate = envelope || sponsored || action.kind === 'delegation' ? deps.delegate : undefined
 if ((envelope || sponsored || action.kind === 'delegation') && !delegate) throw new ActionPreparationError('unsupported', { reason: 'unsupported-format' })
 const user = envelope ? action.to : input.sourceAddress
 const payer = input.sourceAddress
 const chain = await read(() => rpc.chainId(options.signal), deps, options)
 if (chain !== input.chainGid) throw new ActionPreparationError('prerequisite-failed', { reason: 'network-mismatch', expected: input.chainGid, actual: chain })
 const [nonce, sourceCode, balance, delegateNonce, delegateCode] = await read(() => Promise.all([
  rpc.nonce(payer, options.signal), rpc.code(user, options.signal), rpc.balance(payer, options.signal),
  delegate ? rpc.storage(user, delegate.nonceSlot, options.signal) : Promise.resolve(undefined),
  delegate ? rpc.code(delegate.address, options.signal) : Promise.resolve(undefined),
 ]), deps, options)
 if (delegate && (!delegateCode || delegateCode === '0x')) changed(['source'])
 const currentNonce = decimal(nonce, MAX_COUNTER, ['nonce'])
 const needsAccountNonce = !sponsored || sourceCode === '0x' || ('payment' in action && action.payment.mode === 'sponsored' && action.payment.authorization !== undefined)
 const observations: { -readonly [K in keyof EvmObservationFacts]: EvmObservationFacts[K] } = { sourceId: deps.sourceId, observedAt: deps.now(), sourceCode, payerAddress: payer, payerBalance: balance, ...(needsAccountNonce ? { accountNonce: currentNonce } : {}), ...(delegateCode === undefined ? {} : { delegateCode }), ...(delegateNonce === undefined ? {} : { delegateNonce: decimal(delegateNonce, MAX_COUNTER, ['delegateNonce']) }) }
 const result = (complete: Action): PreparedEvm => {
  const { gas: gasObservation, maximumFeeBase, sponsorBalance, ...common } = observations
  let accepted: EvmPreparationObservations
  if (complete.kind === 'delegation') {
   if (common.accountNonce === undefined) invalid(['observations'])
   accepted = { ...common, kind: 'delegation', accountNonce: common.accountNonce }
  } else if (complete.payment.mode === 'sponsored') {
   if (sponsorBalance === undefined || common.delegateCode === undefined || common.delegateNonce === undefined) invalid(['observations'])
   accepted = { ...common, kind: 'sponsored', sponsorBalance, delegateCode: common.delegateCode, delegateNonce: common.delegateNonce }
  } else {
   if (gasObservation === undefined || maximumFeeBase === undefined || common.accountNonce === undefined) invalid(['observations'])
   accepted = { ...common, kind: 'self', accountNonce: common.accountNonce, gas: gasObservation, maximumFeeBase }
  }
  return freezeOwned({ family: 'evm', chainGid: input.chainGid, sourceAddress: input.sourceAddress, parameters: { family: 'evm', action: complete }, observations: accepted })
 }
 if (action.kind === 'delegation') {
  if (!delegate || sourceCode !== marker(delegate.address)) changed(['source'])
  const account_nonce = action.account_nonce ?? nonce
  decimal(account_nonce, MAX_COUNTER, ['action', 'account_nonce'])
  if (BigInt(account_nonce) !== BigInt(nonce)) changed(['nonce'])
  return result({ kind: 'delegation', account_nonce })
 }
 let call: EvmEstimateCall
 if (action.kind === 'sponsor_envelope' || action.kind === 'sponsor_delegation') {
  if (evmAddress(user) === evmAddress(payer)) invalid(['action', 'to'])
  const proof = inspectIngredient(action.ingredient, { chainGid: input.chainGid, sourceAddress: user, sponsorAddress: payer }, delegate)
  if (proof.state !== 'verified') changed(['ingredient'])
  const decoded = decodeIngredient(action.ingredient), auth = decoded.authorization
  if (action.kind === 'sponsor_delegation' ? decoded.action !== undefined || !auth || evmAddress(auth.delegate) !== ZERO_EVM_ADDRESS : !decoded.action || !delegate || (auth && evmAddress(auth.delegate) !== evmAddress(delegate.address))) invalid(['action', 'ingredient'])
  if (auth && auth.chainId !== BigInt(input.chainGid.slice(7))) invalid(['action', 'ingredient'])
  if (auth) {
   if (sourceCode !== '0x' && (!delegate || sourceCode !== marker(delegate.address))) changed(['source', 'ingredient'])
   const userNonce = await read(() => rpc.nonce(user, options.signal), deps, options)
   if (auth.nonce !== BigInt(userNonce)) changed(['ingredient', 'nonce'])
   observations.authorizationNonce = userNonce
  }
  if (decoded.action && decoded.action.delegateNonce.toString() !== delegateNonce) changed(['ingredient', 'nonce'])
  if (action.kind === 'sponsor_envelope' && !auth && (!delegate || sourceCode !== marker(delegate.address))) changed(['source', 'ingredient'])
  call = { from: payer, to: user, value: '0x0', data: decoded.action ? handleOpsCalldata(decoded.action.userOps, decoded.action.r, decoded.action.vs) : '0x' }
  if (auth) call.authorizationList = [{ chainId: quantity(auth.chainId.toString()), address: auth.delegate, nonce: quantity(auth.nonce.toString()), yParity: quantity(auth.yParity.toString()), r: quantity(`0x${auth.r}`), s: quantity(`0x${auth.s}`) }]
 } else {
  if (action.kind === 'contract_call') call = { from: user, to: action.to, value: quantity(action.value), data: action.data }
  else call = encodedTransferCall(user, action.kind === 'erc20_approve' ? action.spender : action.to, action.amount, action.kind, 'token' in action ? action.token : undefined)
  if ('token' in action) {
   observations.tokenCode = await read(() => rpc.code(action.token, options.signal), deps, options)
   if (observations.tokenCode === '0x') changed(['asset'])
   if (action.kind === 'erc20_transfer') {
    observations.tokenBalance = await read(() => rpc.tokenBalance(action.token, user, options.signal), deps, options)
    if (BigInt(observations.tokenBalance) < BigInt(action.amount)) throw new ActionPreparationError('prerequisite-failed', { reason: 'insufficient-funds', required: action.amount, available: observations.tokenBalance })
   }
  }
 }
 const nativeValue = action.kind === 'transfer' ? action.amount : action.kind === 'contract_call' ? action.value : '0'
 if (BigInt(balance) < BigInt(nativeValue)) throw new ActionPreparationError('prerequisite-failed', { reason: 'insufficient-funds', required: nativeValue, available: balance })
 if (action.kind !== 'sponsor_envelope' && action.kind !== 'sponsor_delegation' && action.payment.mode === 'sponsored') {
  const p = action.payment
  try { evmAddress(p.sponsor) } catch { invalid(['action', 'payment', 'sponsor']) }
  if (evmAddress(user) === evmAddress(p.sponsor)) invalid(['action', 'payment', 'sponsor'])
  if (!delegate || delegateNonce === undefined || (sourceCode !== '0x' && sourceCode !== marker(delegate.address))) changed(['source'])
  const sponsorBalance = await read(() => rpc.balance(p.sponsor, options.signal), deps, options)
  if (BigInt(sponsorBalance) === 0n) throw new ActionPreparationError('prerequisite-failed', { reason: 'insufficient-funds', available: sponsorBalance })
  observations.sponsorBalance = sponsorBalance
  const actualDelegateNonce = p.delegate_nonce ?? delegateNonce
  decimal(actualDelegateNonce, MAX_COUNTER, ['action', 'payment', 'delegate_nonce'])
  if (BigInt(actualDelegateNonce) !== BigInt(delegateNonce)) changed(['nonce'])
  const authorization = p.authorization ?? (sourceCode === '0x' ? { delegate: delegate.address, account_nonce: nonce } : undefined)
  if (authorization && (evmAddress(authorization.delegate) !== evmAddress(delegate.address) || BigInt(decimal(authorization.account_nonce, MAX_COUNTER, ['action', 'payment', 'authorization', 'account_nonce'])) !== BigInt(nonce))) changed(['nonce', 'source'])
  if (sourceCode === '0x' && !authorization) invalid(['action', 'payment', 'authorization'])
  return result({ ...action, payment: { mode: 'sponsored', sponsor: p.sponsor, delegate_nonce: actualDelegateNonce, ...(authorization ? { authorization } : {}) } })
 }
 const p = action.payment
 if (p.mode !== 'self') invalid(['action', 'payment'])
 const actualNonce = p.nonce ?? nonce
 if (BigInt(decimal(actualNonce, MAX_COUNTER, ['action', 'payment', 'nonce'])) !== BigInt(nonce)) changed(['nonce'])
 const fees = p.max_fee_per_gas !== undefined && p.max_priority_fee_per_gas !== undefined ? { max_fee_per_gas: p.max_fee_per_gas, max_priority_fee_per_gas: p.max_priority_fee_per_gas } : await read(() => rpc.fees(options.signal), deps, options)
 if (p.max_fee_per_gas !== undefined) {
  const baseFee = await read(() => rpc.baseFee(options.signal), deps, options)
  if (BigInt(baseFee) > BigInt(p.max_fee_per_gas)) changed(['fee-rate'])
 }
 const gas = await gasFor(call, p.gas_limit, deps, options)
 const maximumFeeBase = (BigInt(gas.limit) * BigInt(fees.max_fee_per_gas)).toString()
 const required = BigInt(maximumFeeBase) + BigInt(nativeValue)
 if (BigInt(balance) < required) throw new ActionPreparationError('prerequisite-failed', { reason: 'insufficient-funds', required: required.toString(), available: balance })
 observations.gas = gas
 observations.maximumFeeBase = maximumFeeBase
 return result({ ...action, payment: { mode: 'self', nonce: actualNonce, gas_limit: gas.limit, ...fees } })
}
function requireObservations(prepared: PreparedEvm) {
 if (!prepared.observations) throw new ActionPreparationError('invalid-input', { reason: 'missing-input', path: ['observations'] })
 return prepared.observations
}
/** Strict first-creation baseline checks; no replacement parameters escape this operation. */
export async function checkEvmPrepared(prepared: PreparedEvm, deps: EvmPreparationDeps, options: PreparationControl = {}): Promise<void> {
 guard(options)
 prepared = structuredClone(prepared)
 const previous = requireObservations(prepared)
 if (previous.sourceId !== deps.sourceId) changed(['network'])
 const fresh = await prepareEvm({ chainGid: prepared.chainGid, sourceAddress: prepared.sourceAddress, action: prepared.parameters.action }, deps, options)
 const current = requireObservations(fresh)
 if (!sameActionParameters(prepared.parameters, fresh.parameters)) changed(['gas', 'nonce'])
 for (const key of ['sourceCode', 'delegateCode', 'tokenCode'] as const) if (previous[key] !== current[key]) changed(['source'])
 for (const key of ['accountNonce', 'delegateNonce', 'authorizationNonce'] as const) if (previous[key] !== current[key]) changed(['nonce'])
 for (const key of ['payerBalance', 'tokenBalance', 'sponsorBalance'] as const) if (previous[key] !== current[key]) changed(['balance'])
 const oldGas = previous.gas, newGas = current.gas
 if (oldGas && (!newGas || oldGas.estimate !== newGas.estimate || oldGas.estimateFailure !== newGas.estimateFailure || oldGas.limit !== newGas.limit)) changed(['gas'])
 guard(options)
}
/** Send feasibility is intentionally narrower than the first-creation baseline. */
export async function checkEvmSendable(prepared: PreparedEvm, deps: EvmSendableDeps, options: PreparationControl = {}): Promise<void> {
 guard(options)
 prepared = structuredClone(prepared)
 const observed = requireObservations(prepared), action = prepared.parameters.action, rpc = deps.rpc
 if (observed.sourceId !== deps.sourceId) changed(['network'])
 if (!('payment' in action) || action.payment.mode !== 'self') throw new ActionPreparationError('unsupported', { reason: 'unsupported-format' })
 const chain = await read(() => rpc.chainId(options.signal), deps, options)
 if (chain !== prepared.chainGid) changed(['network'])
 const user = action.kind === 'sponsor_envelope' || action.kind === 'sponsor_delegation' ? action.to : prepared.sourceAddress
 const [nonce, balance, baseFee, sourceCode] = await read(() => Promise.all([rpc.nonce(prepared.sourceAddress, options.signal), rpc.balance(prepared.sourceAddress, options.signal), rpc.baseFee(options.signal), rpc.code(user, options.signal)]), deps, options)
 if (BigInt(nonce) !== BigInt(action.payment.nonce)) changed(['nonce'])
 if (BigInt(baseFee) > BigInt(action.payment.max_fee_per_gas)) changed(['fee-rate'])
 const nativeValue = action.kind === 'transfer' ? BigInt(action.amount) : action.kind === 'contract_call' ? BigInt(action.value) : 0n
 const required = BigInt(action.payment.gas_limit) * BigInt(action.payment.max_fee_per_gas) + nativeValue
 if (BigInt(balance) < required) throw new ActionPreparationError('prerequisite-failed', { reason: 'insufficient-funds', required: required.toString(), available: balance })
 if (sourceCode !== observed.sourceCode) changed(['source'])
 if (action.kind === 'erc20_transfer' || action.kind === 'erc20_approve') {
  const code = await read(() => rpc.code(action.token, options.signal), deps, options)
  if (code === '0x' || code !== observed.tokenCode) changed(['asset'])
  if (action.kind === 'erc20_transfer') {
   const tokenBalance = await read(() => rpc.tokenBalance(action.token, user, options.signal), deps, options)
   if (BigInt(tokenBalance) < BigInt(action.amount)) throw new ActionPreparationError('prerequisite-failed', { reason: 'insufficient-funds', required: action.amount, available: tokenBalance })
  }
 }
 if (action.kind === 'sponsor_envelope' || action.kind === 'sponsor_delegation') {
  const proof = inspectIngredient(action.ingredient, { chainGid: prepared.chainGid, sourceAddress: user, sponsorAddress: prepared.sourceAddress }, deps.delegate)
  if (proof.state !== 'verified' || !deps.delegate) changed(['ingredient'])
  const delegate = deps.delegate
  const [code, delegateNonce] = await read(() => Promise.all([rpc.code(delegate.address, options.signal), rpc.storage(user, delegate.nonceSlot, options.signal)]), deps, options)
  if (code === '0x' || code !== observed.delegateCode || delegateNonce !== observed.delegateNonce || (proof.delegateNonce !== undefined && delegateNonce !== proof.delegateNonce)) changed(['ingredient', 'nonce'])
  if (proof.accountNonce !== undefined) {
   const accountNonce = await read(() => rpc.nonce(user, options.signal), deps, options)
   if (accountNonce !== proof.accountNonce || accountNonce !== observed.authorizationNonce) changed(['ingredient', 'nonce'])
  }
  if (action.kind === 'sponsor_delegation' ? sourceCode !== marker(delegate.address) : proof.accountNonce === undefined && sourceCode !== marker(delegate.address)) changed(['source', 'ingredient'])
 }
 guard(options)
}
/** Inspect full saved parameters without pretending to restore lost monetary consent. */
export async function inspectEvmParameters(input: EvmInspectionInput, deps: EvmPreparationDeps, options: PreparationControl = {}): Promise<EvmPreparationObservations> {
 guard(options)
 input = structuredClone(input)
 const parsed = parseActionParameters(input.parameters)
 if (!parsed.ok || parsed.parameters.family !== 'evm') invalid(['parameters'])
 const prepared = await prepareEvm({ chainGid: input.chainGid, sourceAddress: input.sourceAddress, action: input.parameters.action }, deps, options)
 if (!sameActionParameters(prepared.parameters, input.parameters)) changed(['nonce', 'gas'])
 return requireObservations(prepared)
}
function unavailable(reason: MaximumUnavailableReason, funds?: MaximumFunds): MaximumResult {
 return freezeOwned(reason === 'unavailable-balance' ? { state: 'unavailable', reason } : { state: 'unavailable', reason, ...(funds ? { funds } : {}) })
}
/** Bounded native/token transfer Maximum; never applies to opaque calls. */
export async function maximumEvm(request: EvmMaximumInput, deps: EvmMaximumDeps, options: PreparationControl = {}): Promise<MaximumResult> {
 guard(options)
 request = structuredClone(request)
 if (request.chainGid !== deps.chainGid) return unavailable('stale-context')
 const rpc = deps.rpc, source = evmAddress(request.sourceAddress), payer = evmAddress(request.payerAddress)
 const token = request.asset.kind === 'token' ? evmAddress(request.asset.contract) : undefined
 const nativeGid = deps.nativeAssetGid
 if (nativeGid !== undefined && (!nativeGid.startsWith(`${request.chainGid}/`) || !/^slip44:(0|[1-9][0-9]*)$/.test(nativeGid.slice(request.chainGid.length + 1)))) return unavailable('stale-context')
 let known: MaximumFunds | undefined
 try {
  if (await read(() => rpc.chainId(options.signal), deps, options) !== request.chainGid) return unavailable('unavailable-balance')
  const [balance, sourceCode, nonce, tokenCode] = await read(() => Promise.all([token ? rpc.tokenBalance(token, source, options.signal) : rpc.balance(source, options.signal), rpc.code(source, options.signal), rpc.nonce(source, options.signal), token ? rpc.code(token, options.signal) : Promise.resolve(undefined)]), deps, options)
  decimal(nonce, MAX_COUNTER, ['nonce'])
  if (tokenCode === '0x') return unavailable('unavailable-balance')
  // Maximum carries raw units; token metadata is not required or invented.
  const funds = { ...(token ? { assetGid: `${request.chainGid}/erc20:${token}` } : nativeGid === undefined ? {} : { assetGid: nativeGid }), balanceBase: balance }
  known = funds
  if (sourceCode !== '0x' && (!deps.delegate || sourceCode !== marker(deps.delegate.address))) return unavailable('unsupported-action', funds)
  if (nativeGid === undefined) return unavailable('unavailable-estimate', funds)
  if (source !== payer) {
   const delegate = deps.delegate
   if (!delegate) return unavailable('unsupported-action', funds)
   const [payerBalance, code, delegateNonce] = await read(() => Promise.all([rpc.balance(payer, options.signal), rpc.code(delegate.address, options.signal), rpc.storage(source, delegate.nonceSlot, options.signal)]), deps, options)
   decimal(delegateNonce, MAX_COUNTER, ['delegateNonce'])
   if (code === '0x' || BigInt(payerBalance) === 0n) return unavailable('insufficient-fee', funds)
   return freezeOwned({ state: 'ready', principal: { ...funds, maximumBase: balance }, fee: { state: 'pending-ingredient', assetGid: nativeGid } })
  }
  if (!request.recipient || BigInt(balance) === 0n) return unavailable('unavailable-estimate', funds)
  const fees = await read(() => rpc.fees(options.signal), deps, options)
  const maxFee = BigInt(fees.max_fee_per_gas)
  const limitFor = (estimate: string) => {
   const value = BigInt(decimal(estimate, MAX_COUNTER, ['gasEstimate']))
   if (value <= 0n) throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' })
   if (request.gasLimit !== undefined) { const manual = BigInt(decimal(request.gasLimit, MAX_COUNTER, ['gasLimit'])); return manual >= value ? manual : undefined }
   return (value * 5n + 3n) / 4n
  }
  if (token) {
   const nativeBalance = await read(() => rpc.balance(source, options.signal), deps, options)
   const estimate = await read(() => rpc.estimate(encodedTransferCall(source, request.recipient!, balance, 'erc20_transfer', token), options.signal), deps, options)
   const limit = limitFor(estimate)
   if (limit === undefined) return unavailable('unavailable-estimate', funds)
   const reserve = limit * maxFee
   if (BigInt(nativeBalance) < reserve) return unavailable('insufficient-fee', funds)
   return freezeOwned({ state: 'ready', principal: { ...funds, maximumBase: balance }, fee: { state: 'estimated', assetGid: nativeGid, reserveBase: reserve.toString() } })
  }
  let estimate = await read(() => rpc.estimate(encodedTransferCall(source, request.recipient!, '1', 'transfer'), options.signal), deps, options)
  let limit = limitFor(estimate)
  if (limit === undefined) return unavailable('unavailable-estimate', funds)
  let reserve = limit * maxFee, candidate = BigInt(balance) - reserve
  if (candidate <= 0n) return unavailable('insufficient-fee', funds)
  for (let attempt = 0; attempt < 2; attempt++) {
   estimate = await read(() => rpc.estimate(encodedTransferCall(source, request.recipient!, candidate.toString(), 'transfer'), options.signal), deps, options)
   limit = limitFor(estimate)
   if (limit === undefined) return unavailable('unavailable-estimate', funds)
   const required = limit * maxFee
   if (required <= reserve) return freezeOwned({ state: 'ready', principal: { ...funds, maximumBase: candidate.toString() }, fee: { state: 'estimated', assetGid: nativeGid, reserveBase: reserve.toString() } })
   if (attempt === 1) return unavailable('unavailable-estimate', funds)
   reserve = required; candidate = BigInt(balance) - reserve
   if (candidate <= 0n) return unavailable('insufficient-fee', funds)
  }
  return unavailable('unavailable-estimate', funds)
 } catch (error) {
  guard(options)
  if (deps.isAccessError?.(error) || (error instanceof Error && error.name === 'AbortError') || !(error instanceof ActionPreparationError)) throw error
  return known ? unavailable('unavailable-estimate', known) : unavailable('unavailable-balance')
 }
}
