import type { PreparationControl, TronProtocolPolicy, TronMaximumInput, MaximumResult } from '../../contracts/preparation.js'
import type { TronParameters } from '../../contracts/models.js'
import type { TronRpc } from './rpc.js'
export type { PreparationControl, TronMaximumInput, MaximumResult }
export type TronAction = TronParameters['action']
export type TronDraftAction = Exclude<TronAction, { kind: 'trc20_transfer' | 'contract_call' }> | (Omit<Extract<TronAction, { kind: 'trc20_transfer' }>, 'fee_limit'> & { readonly fee_limit?: string }) | (Omit<Extract<TronAction, { kind: 'contract_call' }>, 'fee_limit'> & { readonly fee_limit?: string })
export interface TronReference { readonly ref_block_bytes: string; readonly ref_block_hash: string; readonly timestamp_unix_ms: number; readonly expiration_unix_ms: number }
export interface TronPreparationInput { readonly chainGid: string; readonly sourceAddress: string; readonly action: TronDraftAction; readonly tokenDecimals?: number; readonly expiryDurationMs?: number; readonly reference?: TronReference }
export interface TronNativePreparationInput extends Omit<TronPreparationInput, 'action'> { readonly action: Extract<TronAction, { kind: 'transfer' }> }
export interface TronResolvedNetwork { readonly family: 'tron'; readonly chainGid: string; readonly nativeAssetGid: string; readonly tronPolicy?: TronProtocolPolicy }
export interface TronPreparationDeps { readonly network: TronResolvedNetwork; readonly sourceId: string; readonly rpc: TronRpc; readonly now: () => number; readonly isAccessError?: (error: unknown) => boolean }
export function resolvedTronNetwork(deps: TronPreparationDeps, chainGid: string) { return deps.network.chainGid === chainGid ? deps.network : undefined }
