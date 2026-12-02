import type { LifiStep, LifiSwapRequestInput, LifiFeeCost, LifiGasCost } from './provider-models.js'
import type { PreparationControl, PreparedEvm, PreparedTron, PreparedBitcoin } from '../../contracts/preparation.js'
import type { EvmDraftPayment, EvmPreparationDeps } from '../../prepare/evm/index.js'
import type { TronPreparationDeps } from '../../prepare/tron/index.js'
export type LifiOptions = PreparationControl
export interface LifiSwapRequest {
 readonly from: Readonly<{ assetId: string; address: string; amount: string }>
 readonly to: Readonly<{ assetId: string; address: string }>
 readonly slippageBps: number
}
export interface LifiAsset {
 readonly assetId: string
 readonly chainGid: string
 readonly family: 'evm' | 'tron' | 'bitcoin'
 readonly providerChainId: number
 readonly providerTokenAddress: string
 readonly kind: 'native' | 'token'
 readonly contractAddress?: string
}
export interface LifiReadDeps {
 resolveAsset(assetId: string, signal?: AbortSignal): Promise<LifiAsset>
 validateAddress(chainGid: string, address: string, signal?: AbortSignal): Promise<boolean>
 getQuote(input: LifiSwapRequestInput, signal?: AbortSignal): Promise<unknown>
 getRoutes(input: LifiSwapRequestInput, signal?: AbortSignal): Promise<unknown>
 getStepTransaction(step: LifiStep, signal?: AbortSignal): Promise<unknown>
}
export interface LifiConditions {
 readonly expectedAmount: string
 readonly minimumAmount: string
 readonly feeCosts?: readonly LifiFeeCost[]
 readonly gasCosts?: readonly LifiGasCost[]
 readonly approvalAddress?: string
 readonly durationSeconds?: number
}
export type LifiProposal = Readonly<{ mode: 'quote' | 'route'; request: LifiSwapRequest; step: LifiStep; conditions: LifiConditions; tool: string; routeId?: string }>
export type QuoteResult = Readonly<{ status: 'available'; proposal: LifiProposal }> | Readonly<{ status: 'no-route' }>
export interface TokenAllowanceInput { readonly chainGid: string; readonly family: 'evm' | 'tron'; readonly token: string; readonly owner: string; readonly spender: string }
export interface AllowanceReadDeps { readTokenAllowance(input: TokenAllowanceInput, signal?: AbortSignal): Promise<string> }
export type TokenApprovalInput = TokenAllowanceInput & Readonly<{ amount: string; payment?: EvmDraftPayment }>
export interface ApprovalDeps { readonly evm?: EvmPreparationDeps; readonly tron?: TronPreparationDeps }
export interface LifiSwapPreparationInput { readonly request: LifiSwapRequest; readonly proposal: LifiProposal; readonly context: Readonly<{ payment?: EvmDraftPayment; addressFormat?: string }> }
export interface LifiPreparationDeps extends LifiReadDeps, ApprovalDeps {}
export interface PreparedLifiSwap { readonly proposal: LifiProposal; readonly prepared: PreparedEvm | PreparedTron | PreparedBitcoin }
