import type { PreparationControl, PreparedBitcoin, BitcoinPreparationObservations, BitcoinCoin } from '../../contracts/preparation.js'
import { ActionPreparationError } from '../../contracts/preparation.js'
import { freezeOwned, parseActionParameters, sameActionParameters } from '../../contracts/parameters.js'
import type { BitcoinParameters } from '../../contracts/models.js'
import type { Frozen } from '../../contracts/preparation.js'
import type { BitcoinPreparationDeps } from './types.js'
import { prepareBitcoin, guard, readBitcoin } from './prepare.js'
import { bitcoinAddressScript } from './address.js'

import { bitcoinTransactionFacts } from '../../internal/bitcoin-policy.js'
export interface BitcoinInspectionInput { readonly chainGid: string; readonly sourceAddress: string; readonly parameters: Frozen<BitcoinParameters> }
export interface BitcoinInspection { readonly sourceId: string; readonly utxoSourceId: string; readonly observedAt: number; readonly inputSum: string; readonly feeBase: string; readonly virtualSize: number }
export type BitcoinSendableDeps = Pick<BitcoinPreparationDeps, 'sourceId' | 'utxoSourceId' | 'readUtxos' | 'genesis' | 'isAccessError'>
export type BitcoinInspectionDeps = BitcoinSendableDeps & Pick<BitcoinPreparationDeps, 'now'>
function invalid(): never { throw new ActionPreparationError('invalid-input', { reason: 'missing-input', path: ['observations'] }) }
function changed(): never { throw new ActionPreparationError('prerequisite-failed', { reason: 'state-changed', fields: ['input'] }) }
async function selectedInputs(input: BitcoinInspectionInput, deps: BitcoinSendableDeps, options: PreparationControl) {
 const genesis = await readBitcoin(() => deps.genesis(options.signal), deps, options)
 if (genesis !== input.chainGid) throw new ActionPreparationError('prerequisite-failed', { reason: 'network-mismatch', expected: input.chainGid, actual: genesis })
 const coins = await readBitcoin(() => deps.readUtxos({ chainGid: input.chainGid, sourceAddress: input.sourceAddress }, options.signal), deps, options)
 const byOutpoint = new Map(coins.map(coin => [`${coin.txid}:${coin.vout}`, coin]))
 if (byOutpoint.size !== coins.length) throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' })
 const sourceScript = await bitcoinAddressScript(input.sourceAddress, input.chainGid)
 guard(options)
 const seen = new Set<string>()
 for (const selected of input.parameters.action.inputs) {
  const key = `${selected.txid}:${selected.vout}`
  const current = byOutpoint.get(key)
  if (seen.has(key) || current?.amount !== selected.amount || current.script_pubkey !== selected.script_pubkey || current.script_pubkey !== sourceScript) changed()
  seen.add(key)
 }
 return sourceScript
}
/** Immutable send feasibility: no fee recommendation, selection or replacement action. */
export async function checkBitcoinSendable(prepared: PreparedBitcoin, deps: BitcoinSendableDeps, options: PreparationControl = {}): Promise<void> {
 guard(options)
 prepared = structuredClone(prepared)
 const observed = prepared.observations
 if (!observed) invalid()
 if (observed.sourceId !== deps.sourceId || observed.utxoSourceId !== deps.utxoSourceId) changed()
 await selectedInputs(prepared, deps, options)
 guard(options)
}
/** First creation additionally preserves the reviewed fee, selected inputs and scripts. */
export async function checkBitcoinPrepared(prepared: PreparedBitcoin, deps: BitcoinPreparationDeps, options: PreparationControl = {}): Promise<void> {
 guard(options)
 prepared = structuredClone(prepared)
 const observed: BitcoinPreparationObservations | undefined = prepared.observations
 if (!observed) invalid()
 if (observed.sourceId !== deps.sourceId || observed.utxoSourceId !== deps.utxoSourceId) changed()
 if (prepared.parameters.action.kind !== 'transfer') {
  await selectedInputs(prepared, deps, options)
  return
 }
 const format = /^0014/.test(observed.sourceScript) ? 'p2wpkh' : 'p2sh'
 const fresh = await prepareBitcoin({ chainGid: prepared.chainGid, sourceAddress: prepared.sourceAddress, addressFormat: format + (deps.network.environment === 'testnet' ? '-testnet' : ''), action: { kind: 'transfer', to: prepared.parameters.action.to, amount: prepared.parameters.action.amount }, selectedOutpoints: prepared.parameters.action.inputs.map(coin => `${coin.txid}:${coin.vout}`), ...(observed.feeRateSource === 'explicit' ? { feeRate: observed.feeRate } : {}) }, deps, options)
 if (!fresh.observations || fresh.observations.feeRate.numerator * observed.feeRate.denominator !== observed.feeRate.numerator * fresh.observations.feeRate.denominator || fresh.observations.sourceScript !== observed.sourceScript || !sameActionParameters(fresh.parameters, prepared.parameters)) changed()
 guard(options)
}
/** Inspect a complete saved transfer or ordered transaction without selecting replacement inputs. */
export async function inspectBitcoinParameters(input: BitcoinInspectionInput, deps: BitcoinInspectionDeps, options: PreparationControl = {}): Promise<BitcoinInspection> {
 guard(options)
 input = structuredClone(input)
 const parsed = parseActionParameters(input.parameters)
 if (!parsed.ok || parsed.parameters.family !== 'bitcoin') throw new ActionPreparationError('invalid-input', { reason: 'invalid-value', path: ['parameters'] })
 const sourceScript = await selectedInputs(input, deps, options)
 const action = input.parameters.action
 let facts
 if (action.kind === 'transaction') facts = bitcoinTransactionFacts(action)
 else {
  const recipientScript = await bitcoinAddressScript(action.to, input.chainGid)
  guard(options)
  const change = BigInt(action.change ?? '0')
  facts = bitcoinTransactionFacts({ kind: 'transaction', version: 2, lock_time: 0, inputs: action.inputs.map(coin => ({ ...coin, sequence: 4294967295 })), outputs: [{ amount: action.amount, script_pubkey: recipientScript }, ...(change > 0n ? [{ amount: change.toString(), script_pubkey: sourceScript }] : [])] })
 }
 return freezeOwned({ sourceId: deps.sourceId, utxoSourceId: deps.utxoSourceId, observedAt: deps.now(), ...facts })
}
