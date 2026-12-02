import type { EvmParameters, TronParameters, BitcoinParameters } from './models.js'
import { freezeOwned } from './parameters.js'
export interface PreparationControl { signal?: AbortSignal; isCurrent?: () => boolean }
export type RpcTextReader = (url: string, init: RequestInit, options: { signal?: AbortSignal }) => Promise<string>
export type Frozen<T> = T extends object ? { readonly [K in keyof T]: Frozen<T[K]> } : T
export interface EvmMaximumInput { chainGid: string; sourceAddress: string; payerAddress: string; asset: Readonly<{ kind: 'native' } | { kind: 'token'; contract: string }>; recipient?: string; gasLimit?: string }
export interface BitcoinMaximumInput { chainGid: string; sourceAddress: string; addressFormat: string; recipient?: string; selectedOutpoints?: readonly string[]; feeRate?: Readonly<{ numerator: bigint; denominator: bigint }> }
export interface TronMaximumInput { chainGid: string; sourceAddress: string; recipient?: string; expiryDurationMs?: number }
export interface MaximumFunds { assetGid?: string; decimals?: number; balanceBase: string }
export interface MaximumPrincipal extends MaximumFunds { maximumBase: string }
export type MaximumFee = { state: 'estimated'; assetGid: string; decimals?: number; reserveBase: string } | { state: 'pending-ingredient'; assetGid: string; decimals?: number }
export type MaximumUnavailableReason = 'unsupported-action' | 'unavailable-balance' | 'unavailable-estimate' | 'insufficient-fee' | 'incomplete-utxos' | 'input-limit' | 'dust' | 'stale-context' | 'payer-fee-requires-signature'
export type MaximumDetails = Readonly<{ inputCount?: number; limit?: number }>
export type MaximumUnavailable = { state: 'unavailable'; reason: 'unavailable-balance'; details?: MaximumDetails; funds?: never } | { state: 'unavailable'; reason: Exclude<MaximumUnavailableReason, 'unavailable-balance'>; details?: MaximumDetails; funds?: Readonly<MaximumFunds> }
export type MaximumResult = { state: 'ready'; principal: Readonly<MaximumPrincipal>; fee: Readonly<MaximumFee> } | MaximumUnavailable
export type BitcoinMaximumResult = (Extract<MaximumResult, { state: 'ready' }> & { chosenOutpoints: readonly string[] }) | MaximumUnavailable
export interface EvmGasObservation { source: 'estimate' | 'manual'; estimate?: string; headroom: '5/4'; limit: string; estimateFailure?: 'rpc' | 'revert' | 'unsupported' | 'http' | 'network' | 'malformed' | 'timeout' }
/** Observational preparation evidence only, never canonical signing authority. */
export interface EvmObservationFacts {
  readonly sourceId: string
  readonly observedAt: number
  readonly sourceCode: string
  readonly payerAddress: string
  readonly payerBalance: string
  readonly accountNonce?: string
  readonly delegateCode?: string
  readonly delegateNonce?: string
  readonly authorizationNonce?: string
  readonly tokenCode?: string
  readonly tokenBalance?: string
  readonly sponsorBalance?: string
  readonly gas?: Readonly<EvmGasObservation>
  readonly maximumFeeBase?: string
}
export type EvmPreparationObservations = Omit<EvmObservationFacts, 'gas' | 'maximumFeeBase' | 'sponsorBalance'> & (
  | Readonly<{ kind: 'self'; accountNonce: string; gas: Readonly<EvmGasObservation>; maximumFeeBase: string; sponsorBalance?: never }>
  | Readonly<{ kind: 'sponsored'; sponsorBalance: string; delegateCode: string; delegateNonce: string; gas?: never; maximumFeeBase?: never }>
  | Readonly<{ kind: 'delegation'; accountNonce: string; gas?: never; maximumFeeBase?: never; sponsorBalance?: never }>
)
export interface PreparedEvm { readonly family: 'evm'; readonly chainGid: string; readonly sourceAddress: string; readonly parameters: Frozen<EvmParameters>; readonly observations?: Readonly<EvmPreparationObservations> }
export interface TronNativeFee { readonly rawBytes: number; readonly signedBytes: number; readonly bandwidth: string; readonly resourceCost: string; readonly activation: boolean; readonly estimatedFeeBase: string; readonly reserveBase: string; readonly feeCap: false }
export interface TronActionFee { readonly rawBytes: number; readonly signedBytes: number; readonly bandwidth: string; readonly resourceCost: string; readonly estimatedFeeBase: string; readonly reserveBase: string; readonly energyEstimate?: string; readonly energyBudget?: string; readonly signedFeeLimitSun: string; readonly freeBandwidthGuaranteed: false }
export interface TronNativeObservations {
  readonly sourceId: string
  readonly observedAt: number
  readonly fees: Readonly<{ transactionFee: string; createAccountFee: string; createSystemFee: string; createBandwidthRate: string }>
  readonly resources: Readonly<{ stake: string; free: string }>
  readonly senderBalance: string
  readonly recipientActive: boolean
  readonly blockHeight: string
}
export interface PreparedTronNative { readonly family: 'tron'; readonly chainGid: string; readonly sourceAddress: string; readonly evidence: 'tron-native'; readonly parameters: Frozen<TronParameters & { action: Extract<TronParameters['action'], { kind: 'transfer' }> }>; readonly observations: Readonly<TronNativeObservations>; readonly fee: Readonly<TronNativeFee> }
export interface PreparedTronAction { readonly family: 'tron'; readonly chainGid: string; readonly sourceAddress: string; readonly evidence: 'tron-action'; readonly parameters: Frozen<TronParameters>; readonly observations: Readonly<TronActionObservations>; readonly fee: Readonly<TronActionFee> }
export type PreparedTron = PreparedTronNative | PreparedTronAction
export type BitcoinCoin = BitcoinParameters['action']['inputs'][number] & { readonly confirmation: 'unknown' }
export interface BitcoinPreparationObservations {
  readonly sourceId: string
  readonly utxoSourceId: string
  readonly observedAt: number
  readonly feeRate: Readonly<{ numerator: bigint; denominator: bigint }>
  readonly feeRateSource: 'explicit' | 'estimate'
  readonly sourceScript: string
  readonly recipientScript: string
  readonly feeBase: string
  readonly inputSum: string
  readonly virtualSize: number
  readonly availableCoins: readonly Readonly<BitcoinCoin>[]
}
export interface PreparedBitcoin { readonly family: 'bitcoin'; readonly chainGid: string; readonly sourceAddress: string; readonly parameters: Frozen<BitcoinParameters>; readonly observations?: Readonly<BitcoinPreparationObservations> }
export type PreparedResult = PreparedEvm | PreparedTron | PreparedBitcoin
export type TronResource = Extract<TronParameters['action'], { kind: 'stake' }>['resource']
export interface TronProtocolPolicy { readonly actions: readonly TronParameters['action']['kind'][]; readonly bandwidth: Readonly<{ formula: 'signed-protobuf-plus-result-reserve'; signatureCount: 1; resultReserveBytes: number }>; readonly energy: Readonly<{ marginBps: number }> }
export interface TronResourceQuota { readonly limit: string
  readonly used: string
  readonly available: string }
export interface TronDelegationRow {
  readonly from: string
  readonly to: string
  readonly bandwidthSun: string
  readonly energySun: string
  readonly bandwidthExpiryMs: string
  readonly energyExpiryMs: string
}
export interface TronAccountObservation {
  readonly active: true
  readonly type: 'normal'
  readonly balanceSun: string
  readonly stake1: Readonly<Record<TronResource, string>>
  readonly stake: Readonly<Record<TronResource, string>>
  readonly outgoing: Readonly<Record<TronResource, string>>
  readonly incoming: Readonly<Record<TronResource, string>>
  readonly pending: readonly Readonly<{ resource: TronResource; amountSun: string; expiresMs: string }>[]
}
export interface TronActionObservations {
  readonly sourceId: string
  readonly chainGid: string
  readonly sourceAddress: string
  readonly observedAt: number
  readonly policy: TronProtocolPolicy
  readonly block: Readonly<{ height: string; timestamp: string; refBlockBytes: string; refBlockHash: string }>
  readonly owner: TronAccountObservation
  readonly energy: TronResourceQuota
  readonly bandwidth: Readonly<{ stake: TronResourceQuota; free: TronResourceQuota; globalFreeAvailability: 'unavailable' }>
  readonly totals: Readonly<{ energyLimit: string; energyWeight: string; bandwidthLimit: string; bandwidthWeight: string }>
  readonly fees: Readonly<{ transactionFee: string; createAccountFee: string; createSystemFee: string; createBandwidthRate: string; energyFee: string; maxFeeLimit: string; unfreezeDelayDays: string }>
  readonly action: TronActionEvidence
}
export type TronActionEvidence =
  | Readonly<{ kind: 'transfer' | 'account_create'; receiverActive: boolean }>
  | Readonly<{ kind: 'stake' }>
  | Readonly<{ kind: 'unstake'; availableSlots: string; maturedSun: string; unfreezeDelayMs: string; mayReduceVotes: true }>
  | Readonly<{ kind: 'withdraw_unstaked'; maturedSun: string }>
  | Readonly<{ kind: 'delegate_resource'; delegableSun: string; receiverActive: true; receiverType: 'normal' }>
  | Readonly<{ kind: 'undelegate_resource'; rows: readonly TronDelegationRow[]; availableSun: string; peers: Readonly<{ from: readonly string[]; to: readonly string[] }> }>
  | Readonly<{ kind: 'trc20_transfer'; balance: string; estimatedEnergy: string; estimateSource: 'estimateenergy' | 'simulation'; returnValue: 'abi-true' | 'empty' }>
  | Readonly<{ kind: 'contract_call'; estimatedEnergy: string; estimateSource: 'estimateenergy' }>
  | Readonly<{ kind: 'contract_call'; estimatedEnergy?: never; estimateSource: 'explicit-limit' }>

export type PreparationFact = 'asset' | 'network' | 'source' | 'payer' | 'nonce' | 'balance' | 'input' | 'fee-rate' | 'resource' | 'reference' | 'expiry' | 'ingredient' | 'gas'


export type ActionPreparationErrorCode = 'invalid-input' | 'unsupported' | 'prerequisite-failed' | 'source-unavailable'
export type ActionPreparationFailure =
  | Readonly<{ reason: 'invalid-value' | 'missing-input'; path: readonly (string | number)[] }>
  | Readonly<{ reason: 'network-mismatch'; expected: string; actual?: string }>
  | Readonly<{ reason: 'insufficient-funds'; asset?: string; required?: string; available?: string }>
  | Readonly<{ reason: 'state-changed'; fields: readonly PreparationFact[] }>
  | Readonly<{ reason: 'expired' | 'reverted' | 'unsupported-format' | 'timeout' | 'network' | 'invalid-response' | 'rpc-error' }>
  | Readonly<{ reason: 'reverted' | 'timeout' | 'network' | 'invalid-response' | 'rpc-error'; stage: 'gas-estimate'; category: 'rpc' | 'revert' | 'unsupported' | 'http' | 'network' | 'malformed' | 'timeout' }>
  | Readonly<{ reason: 'provider-error'; service?: string; providerCode?: string; httpStatus?: number }>
/** Safe failure data: never contains an upstream message, endpoint or raw response. */
export class ActionPreparationError extends Error {
  readonly details: ActionPreparationFailure
  constructor(readonly code: ActionPreparationErrorCode, details: ActionPreparationFailure) {
    super(`Action preparation: ${code} (${details.reason})`)
    this.name = 'ActionPreparationError'
    this.details = freezeOwned(structuredClone(details))
    Object.freeze(this)
  }
}
