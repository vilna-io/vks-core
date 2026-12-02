import { z } from 'zod'
import type { Frozen } from './preparation.js'

const maxInt64 = (1n << 63n) - 1n
const maxUint256 = (1n << 256n) - 1n
function integer(maximum: bigint, minimum = 0n) {
 return z.string().max(maximum.toString().length).refine(value => /^[0-9]+$/.test(value) && BigInt(value) >= minimum && BigInt(value) <= maximum)
}
const quantity = integer(maxUint256)
const counter = integer(maxInt64)
const positiveInt64 = integer(maxInt64, 1n)
const address = z.string().min(1).max(90)
const tronAddress = z.string().regex(/^T[1-9A-HJ-NP-Za-km-z]{33}$/)
const evmAddress = z.string().regex(/^0x[0-9a-fA-F]{40}$/)
const bytes = z.string().max(1024 * 1024).regex(/^0x(?:[0-9a-fA-F]{2})*$/)
const resource = z.enum(['energy', 'bandwidth'])
const uint32 = z.number().int().min(0).max(4294967295).refine(value => !Object.is(value, -0))
const timestamp = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER)
function parameterSchema(strict: boolean) {
 const object = <T extends z.ZodRawShape>(shape: T) => strict ? z.strictObject(shape) : z.object(shape)
 const self = object({ mode: z.literal('self'), nonce: counter, gas_limit: counter, max_fee_per_gas: quantity, max_priority_fee_per_gas: quantity })
 const payment = z.discriminatedUnion('mode', [self, object({ mode: z.literal('sponsored'), sponsor: evmAddress, delegate_nonce: counter, authorization: object({ delegate: evmAddress, account_nonce: counter }).optional() })])
 const evmAction = z.discriminatedUnion('kind', [
  object({ kind: z.literal('transfer'), to: evmAddress, amount: quantity, payment }),
  object({ kind: z.literal('erc20_transfer'), token: evmAddress, to: evmAddress, amount: quantity, payment }),
  object({ kind: z.literal('erc20_approve'), token: evmAddress, spender: evmAddress, amount: quantity, payment }),
  object({ kind: z.literal('contract_call'), to: evmAddress, value: quantity, data: bytes, payment }),
  object({ kind: z.literal('delegation'), account_nonce: counter }),
  object({ kind: z.literal('sponsor_envelope'), to: evmAddress, ingredient: z.string().min(1), payment: self }),
  object({ kind: z.literal('sponsor_delegation'), to: evmAddress, ingredient: z.string().min(1), payment: self }),
 ])
 const tronAction = z.discriminatedUnion('kind', [
  object({ kind: z.literal('transfer'), to: tronAddress, amount: counter }),
  object({ kind: z.literal('trc20_transfer'), token: tronAddress, to: tronAddress, amount: integer(maxUint256, 1n), fee_limit: positiveInt64 }),
  object({ kind: z.literal('contract_call'), to: tronAddress, value: counter, data: bytes, fee_limit: positiveInt64 }),
  object({ kind: z.literal('account_create'), to: tronAddress }),
  object({ kind: z.literal('stake'), resource, amount: positiveInt64 }),
  object({ kind: z.literal('unstake'), resource, amount: positiveInt64 }),
  object({ kind: z.literal('delegate_resource'), to: tronAddress, resource, amount: positiveInt64 }),
  object({ kind: z.literal('undelegate_resource'), to: tronAddress, resource, amount: positiveInt64 }),
  object({ kind: z.literal('withdraw_unstaked') }),
 ])
 const coin = { txid: z.string().regex(/^[0-9a-f]{64}$/), vout: uint32, amount: positiveInt64, script_pubkey: z.string().max(1024 * 1024).regex(/^(?:[0-9a-f]{2})+$/) }
 const bitcoinAction = z.discriminatedUnion('kind', [
  object({ kind: z.literal('transfer'), to: address, amount: counter, inputs: z.array(object(coin)).min(1).max(500), change: counter.optional() }),
  object({ kind: z.literal('transaction'), version: z.number().int().min(-2147483648).max(2147483647), lock_time: uint32, inputs: z.array(object({ ...coin, sequence: uint32 })).min(1).max(500), outputs: z.array(object({ amount: counter, script_pubkey: z.string().regex(/^(?:[0-9a-f]{2})*$/) })).min(1) }),
 ])
 return z.discriminatedUnion('family', [
  object({ family: z.literal('evm'), action: evmAction }),
  object({ family: z.literal('tron'), ref_block_bytes: z.string().regex(/^[0-9a-f]{4}$/), ref_block_hash: z.string().regex(/^[0-9a-f]{16}$/), timestamp_unix_ms: timestamp, expiration_unix_ms: timestamp, action: tronAction }),
  object({ family: z.literal('bitcoin'), action: bitcoinAction }),
 ])
}
const strictSchema = parameterSchema(true)
export type ActionParameters = z.output<typeof strictSchema>
const responseSchema: z.ZodType<ActionParameters> = parameterSchema(false)
export interface ParametersIssue { readonly code: string; readonly path: readonly (string | number)[] }
export type ParametersParseResult = { readonly ok: true; readonly parameters: Frozen<ActionParameters> } | { readonly ok: false; readonly issues: readonly ParametersIssue[] }
/** Own every nested value, including arrays. Never freeze caller-owned objects. */
export function freezeOwned<T>(value: T): T {
 if (value !== null && typeof value === 'object') {
  for (const item of Object.values(value)) freezeOwned(item)
  Object.freeze(value)
 }
 return value
}
/** Strict structural acceptance of an action DTO; not execution or signing validation. */
export function parseActionParameters(value: unknown): ParametersParseResult {
 const result = strictSchema.safeParse(value)
 if (!result.success) {
  const issues = result.error.issues.flatMap<ParametersIssue>(issue => issue.code === 'unrecognized_keys'
   ? issue.keys.map(key => ({ code: issue.code, path: [...issue.path.map(part => typeof part === 'number' ? part : String(part)), key] }))
   : [{ code: issue.code, path: issue.path.map(part => typeof part === 'number' ? part : String(part)) }])
  return freezeOwned({ ok: false, issues })
 }
 if (new TextEncoder().encode(JSON.stringify(result.data)).length > 1024 * 1024) return freezeOwned({ ok: false, issues: [{ code: 'payload-too-large', path: [] }] })
 return freezeOwned({ ok: true, parameters: result.data })
}
/** Read complete known variants from responses with additive metadata. */
export function readActionParameters(value: unknown): Frozen<ActionParameters> | null {
 const result = responseSchema.safeParse(value)
 return result.success && new TextEncoder().encode(JSON.stringify(result.data)).length <= 1024 * 1024 ? freezeOwned(result.data) : null
}
const numericFields: Readonly<Record<string, true>> = { amount: true, value: true, nonce: true, gas_limit: true, max_fee_per_gas: true, max_priority_fee_per_gas: true, account_nonce: true, delegate_nonce: true, change: true, fee_limit: true }
/** Compare recognized semantic fields; preserve all ordered collections. */
export function sameActionParameters(left: Frozen<ActionParameters>, right: Frozen<ActionParameters>): boolean {
 const recognizedLeft = readActionParameters(left), recognizedRight = readActionParameters(right)
 if (!recognizedLeft || !recognizedRight) return false
 const canonical = (value: unknown, family: string, key = ''): unknown => {
  if (typeof value === 'string') {
   if (numericFields[key] && /^[0-9]+$/.test(value)) return BigInt(value).toString()
   if (family === 'evm' && /^0x[0-9a-fA-F]*$/.test(value)) return value.toLowerCase()
  }
  if (Array.isArray(value)) return value.map(item => canonical(item, family))
  if (value && typeof value === 'object') {
   const entries = Object.entries(value).filter(([name, item]) => !(family === 'bitcoin' && key === 'action' && name === 'change' && BigInt(String(item)) === 0n))
   return Object.fromEntries(entries.sort(([a], [b]) => a.localeCompare(b)).map(([name, item]) => [name, canonical(item, family, name)]))
  }
  return value
 }
 return JSON.stringify(canonical(recognizedLeft, recognizedLeft.family)) === JSON.stringify(canonical(recognizedRight, recognizedRight.family))
}
