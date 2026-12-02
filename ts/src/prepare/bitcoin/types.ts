import type { BitcoinCoin } from '../../contracts/preparation.js'
import type { BitcoinFeeRate } from './rpc.js'
export type { BitcoinFeeRate } from './rpc.js'
export interface BitcoinPreparationInput {
 readonly chainGid: string
 readonly sourceAddress: string
 readonly addressFormat: string
 readonly action: Readonly<{ kind: 'transfer'; to: string; amount: string }>
 readonly selectedOutpoints?: readonly string[]
 readonly feeRate?: Readonly<BitcoinFeeRate>
}
export interface BitcoinPreparationDeps {
 readonly network: Readonly<{ chainGid: string; environment: 'mainnet' | 'testnet' }>
 readonly sourceId: string
 readonly utxoSourceId: string
 /** Return a complete authorized snapshot for precisely this chain and source. */
 readUtxos(input: Readonly<{ chainGid: string; sourceAddress: string }>, signal?: AbortSignal): Promise<readonly BitcoinCoin[]>
 genesis(signal?: AbortSignal): Promise<string>
 feeRate?(signal?: AbortSignal): Promise<BitcoinFeeRate>
 now(): number
 isAccessError?(error: unknown): boolean
}
export type BitcoinMaximumDeps = Omit<BitcoinPreparationDeps, 'now' | 'sourceId' | 'utxoSourceId'>
export class BitcoinUtxoUnavailableError extends Error {
 readonly kind = 'address-or-network-unavailable'
 constructor() { super('Bitcoin source unavailable'); this.name = 'BitcoinUtxoUnavailableError' }
}
