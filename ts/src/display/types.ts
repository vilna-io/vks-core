import type { PreparedResult } from '../contracts/preparation.js'

export interface AssetMetadata { readonly symbol: string; readonly decimals: number; readonly rawUnit?: string }
/** Keys are `${chainGid}:native` or `${chainGid}:${contract}` (EVM contracts lowercase). */
export interface DisplayContext { readonly chainGid: string; readonly assets: Readonly<Record<string, Readonly<AssetMetadata>>>; readonly sourceAddress?: string }
/** Uses the shared evidence discriminant, not a second preparation model. */
export type PreparedPresentationInput = PreparedResult
export interface DisplayFact { readonly label: string; readonly value: string; readonly valueKey?: string; readonly monospace?: boolean }
export interface DisplayGroup { readonly label: string; readonly fields: readonly DisplayFact[] }
export interface DisplayWarning { readonly key: string; readonly values?: Readonly<Record<string, string>> }
export interface ActionPresentation {
  readonly stage: 'parameters' | 'prepared' | 'core-view'
  readonly family: 'evm' | 'tron' | 'bitcoin'
  readonly kind: string
  readonly summaryKey: string
  readonly groups: readonly DisplayGroup[]
  readonly confirmation: Readonly<{ amount?: DisplayFact; recipient?: DisplayFact }>
  readonly warnings: readonly DisplayWarning[]
}
export type PresentationResult = { readonly ok: true; readonly presentation: ActionPresentation } | { readonly ok: false; readonly error: { readonly code: 'invalid-data' | 'unsupported-action' | 'context-mismatch' } }
