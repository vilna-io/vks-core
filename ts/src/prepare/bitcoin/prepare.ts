import type { PreparationControl, BitcoinMaximumInput, BitcoinMaximumResult, MaximumFunds, PreparedBitcoin, BitcoinCoin } from '../../contracts/preparation.js'
import { ActionPreparationError } from '../../contracts/preparation.js'
import { freezeOwned } from '../../contracts/parameters.js'
import { bitcoinAddressScript } from './address.js'
import { bitcoinInputSize, bitcoinMaximumPlan, bitcoinSpendSupported, selectBitcoinCoins } from './spend.js'
import type { BitcoinSpendPlan } from './spend.js'
import { BitcoinUtxoUnavailableError, type BitcoinPreparationInput, type BitcoinPreparationDeps } from './types.js'
import type { BitcoinMaximumDeps } from './types.js'
async function resolveFeeRate(explicit: Readonly<{ numerator: bigint; denominator: bigint }> | undefined, deps: Pick<BitcoinPreparationDeps, 'feeRate' | 'isAccessError'>, options: PreparationControl) {
 if (explicit !== undefined) return explicit
 const reader = deps.feeRate
 if (!reader) throw new ActionPreparationError('invalid-input', { reason: 'missing-input', path: ['feeRate'] })
 return readBitcoin(() => reader.call(deps, options.signal), deps, options)
}
export function guard(options: PreparationControl) {
 options.signal?.throwIfAborted()
 if (options.isCurrent && !options.isCurrent()) throw new DOMException('Preparation superseded', 'AbortError')
}
function invalid(path: readonly (string | number)[]): never { throw new ActionPreparationError('invalid-input', { reason: 'invalid-value', path }) }
export async function readBitcoin<T>(read: () => Promise<T>, deps: Pick<BitcoinPreparationDeps, 'isAccessError'>, options: PreparationControl): Promise<T> {
 guard(options)
 try { const result = await read(); guard(options); return result }
 catch (error) {
  if (deps.isAccessError?.(error)) throw error
  guard(options)
  if (error instanceof BitcoinUtxoUnavailableError || error instanceof ActionPreparationError || (error instanceof Error && error.name === 'AbortError')) throw error
  throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' })
 }
}
function chosenCoins(coins: readonly BitcoinCoin[], keys?: readonly string[]) {
 if (keys === undefined) return coins
 if (!keys.length || new Set(keys).size !== keys.length) invalid(['selectedOutpoints'])
 const byKey = new Map(coins.map(coin => [`${coin.txid}:${coin.vout}`, coin]))
 return keys.map(key => {
  const coin = byKey.get(key)
  if (!coin) throw new ActionPreparationError('prerequisite-failed', { reason: 'state-changed', fields: ['input'] })
  return coin
 })
}
function validateSource(input: Pick<BitcoinPreparationInput, 'chainGid' | 'addressFormat'>, deps: Pick<BitcoinPreparationDeps, 'network'>) {
 if (deps.network.chainGid !== input.chainGid) throw new ActionPreparationError('invalid-input', { reason: 'network-mismatch', expected: input.chainGid, actual: deps.network.chainGid })
 if (!bitcoinSpendSupported(input.addressFormat)) throw new ActionPreparationError('unsupported', { reason: 'unsupported-format' })
 if (input.addressFormat.endsWith('-testnet') !== (deps.network.environment === 'testnet')) invalid(['addressFormat'])
}
async function sourceFacts(input: Pick<BitcoinPreparationInput, 'chainGid' | 'sourceAddress' | 'addressFormat'>, deps: BitcoinMaximumDeps, options: PreparationControl) {
 validateSource(input, deps)
 let sourceScript: string
 try { sourceScript = await bitcoinAddressScript(input.sourceAddress, input.chainGid) }
 catch { invalid(['sourceAddress']) }
 guard(options)
 const size = bitcoinInputSize(input.addressFormat)
 if (size === 68 ? !/^0014[0-9a-f]{40}$/.test(sourceScript) : !/^a914[0-9a-f]{40}87$/.test(sourceScript)) invalid(['addressFormat'])
 const genesis = await readBitcoin(() => deps.genesis(options.signal), deps, options)
 if (genesis !== input.chainGid) throw new ActionPreparationError('prerequisite-failed', { reason: 'network-mismatch', expected: input.chainGid, actual: genesis })
 const coins = freezeOwned(structuredClone(await readBitcoin(() => deps.readUtxos({ chainGid: input.chainGid, sourceAddress: input.sourceAddress }, options.signal), deps, options)))
 if (coins.some(coin => coin.script_pubkey !== sourceScript)) throw new ActionPreparationError('prerequisite-failed', { reason: 'state-changed', fields: ['input'] })
 if (new Set(coins.map(coin => `${coin.txid}:${coin.vout}`)).size !== coins.length || coins.some(coin => !/^[0-9a-f]{64}$/.test(coin.txid) || !Number.isSafeInteger(coin.vout) || coin.vout < 0 || coin.vout > 4294967295 || !/^[0-9]+$/.test(coin.amount) || BigInt(coin.amount) <= 0n || BigInt(coin.amount) > 2100000000000000n)) throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' })
 return { sourceScript, coins }
}
export async function prepareBitcoin(input: BitcoinPreparationInput, deps: BitcoinPreparationDeps, options: PreparationControl = {}): Promise<Readonly<PreparedBitcoin>> {
 guard(options)
 input = structuredClone(input)
 if (input.action.kind !== 'transfer' || !/^[0-9]+$/.test(input.action.amount) || BigInt(input.action.amount) <= 0n || BigInt(input.action.amount) > 2100000000000000n) invalid(['action', 'amount'])
 if (input.selectedOutpoints !== undefined && (!input.selectedOutpoints.length || new Set(input.selectedOutpoints).size !== input.selectedOutpoints.length)) invalid(['selectedOutpoints'])
 let recipientScript: string
 try { recipientScript = await bitcoinAddressScript(input.action.to, input.chainGid) }
 catch { invalid(['action', 'to']) }
 guard(options)
 const { sourceScript, coins } = await sourceFacts(input, deps, options)
 const rate = await resolveFeeRate(input.feeRate, deps, options)
 if (rate.numerator < rate.denominator || rate.denominator <= 0n) invalid(['feeRate'])
 const selected = chosenCoins(coins, input.selectedOutpoints)
 let plan: BitcoinSpendPlan
 try { plan = selectBitcoinCoins(selected, input.action.amount, rate, input.addressFormat, 9 + recipientScript.length / 2, input.selectedOutpoints !== undefined) }
 catch { throw new ActionPreparationError('prerequisite-failed', { reason: 'insufficient-funds' }) }
 const inputs = plan.inputs.map(({ txid, vout, amount, script_pubkey }) => ({ txid, vout, amount, script_pubkey }))
 guard(options)
 return freezeOwned({ family: 'bitcoin', chainGid: input.chainGid, sourceAddress: input.sourceAddress,
  parameters: { family: 'bitcoin', action: { ...input.action, inputs, change: plan.change } },
  observations: { sourceId: deps.sourceId, utxoSourceId: deps.utxoSourceId, observedAt: deps.now(), feeRate: structuredClone(rate), feeRateSource: input.feeRate === undefined ? 'estimate' : 'explicit', sourceScript, recipientScript, feeBase: plan.fee, inputSum: plan.inputSum, virtualSize: plan.virtualSize, availableCoins: coins },
 })
}
/** Amount-free exact Maximum. Explicit selections retain their order. */
export async function maximumBitcoin(request: BitcoinMaximumInput, deps: BitcoinMaximumDeps, options: PreparationControl = {}): Promise<BitcoinMaximumResult> {
 guard(options)
 request = structuredClone(request)
 const unavailable = (reason: Exclude<BitcoinMaximumResult, { state: 'ready' }>['reason'], funds?: MaximumFunds): BitcoinMaximumResult => freezeOwned({ state: 'unavailable', reason, ...(funds ? { funds } : {}) }) as BitcoinMaximumResult
 let coins: readonly BitcoinCoin[], sourceScript: string
 try { ({ coins, sourceScript } = await sourceFacts(request, deps, options)) }
 catch (error) {
  if (deps.isAccessError?.(error)) throw error
  guard(options)
  if (error instanceof Error && error.name === 'AbortError') throw error
  if (error instanceof ActionPreparationError && error.details.reason === 'network-mismatch') return unavailable(error.code === 'invalid-input' ? 'stale-context' : 'unavailable-balance')
  if (error instanceof ActionPreparationError && error.details.reason === 'state-changed') return unavailable('unsupported-action')
  if (error instanceof ActionPreparationError && error.details.reason === 'unsupported-format') return unavailable('stale-context')
  if (error instanceof ActionPreparationError && error.details.reason === 'invalid-value') return unavailable('unavailable-balance')
  return unavailable(error instanceof BitcoinUtxoUnavailableError ? 'unavailable-balance' : 'incomplete-utxos')
 }
 const allFunds = { assetGid: `${request.chainGid}/slip44:${deps.network.environment === 'testnet' ? '1' : '0'}`, decimals: 8, balanceBase: coins.reduce((sum, coin) => sum + BigInt(coin.amount), 0n).toString() }
 if (BigInt(allFunds.balanceBase) > 2100000000000000n) return unavailable('unavailable-balance')
 if (coins.some(coin => coin.script_pubkey !== sourceScript)) return unavailable('unsupported-action')
 let selected: readonly BitcoinCoin[]
 try { selected = request.selectedOutpoints?.length === 0 ? [] : chosenCoins(coins, request.selectedOutpoints) }
 catch { return unavailable('incomplete-utxos') }
 const funds = { ...allFunds, balanceBase: selected.reduce((sum, coin) => sum + BigInt(coin.amount), 0n).toString() }
 if (selected.length > 500) return unavailable('input-limit', funds)
 if (!request.recipient || !selected.length) return unavailable(!selected.length ? 'dust' : 'unavailable-estimate', funds)
 let recipientScript: string
 try { recipientScript = await bitcoinAddressScript(request.recipient, request.chainGid) }
 catch { guard(options); return unavailable('unavailable-estimate', funds) }
 guard(options)
 try {
  const rate = await resolveFeeRate(request.feeRate, deps, options)
  const plan = bitcoinMaximumPlan(selected, rate, request.addressFormat, 9 + recipientScript.length / 2)
  return freezeOwned({ state: 'ready', principal: { ...funds, maximumBase: plan.maximum }, fee: { state: 'estimated', assetGid: allFunds.assetGid, decimals: 8, reserveBase: plan.fee }, chosenOutpoints: selected.map(coin => `${coin.txid}:${coin.vout}`) })
 } catch (error) {
  if (deps.isAccessError?.(error)) throw error
  guard(options)
  if (error instanceof Error && error.name === 'AbortError') throw error
  const message = error instanceof Error ? error.message : ''
  return unavailable(message.includes('dust') || message.includes('positive') ? 'dust' : 'unavailable-estimate', funds)
 }
}
