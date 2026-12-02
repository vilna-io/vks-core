/** Canonical input DTOs and signer-computed views; neither grants signing authority. */
import type { ActionParameters } from './parameters.js'
export type { ActionParameters } from './parameters.js'
export type EvmParameters = Extract<ActionParameters, { family: 'evm' }>
export type TronParameters = Extract<ActionParameters, { family: 'tron' }>
export type BitcoinParameters = Extract<ActionParameters, { family: 'bitcoin' }>
export type { TransactionView, EVMTransactionView as EvmView, TronTransactionView as TronView, BitcoinTransactionView as BitcoinView } from './generated/signer/index.js'
