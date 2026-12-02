import { ActionPreparationError } from '../contracts/preparation.js'
/** Reject ambiguous integers. Decimal strings preserve RPC quantities above 2^53. */
export function rpcInteger(value: unknown, name: string, maximum = (1n << 63n) - 1n): string {
  const text = typeof value === 'number' && Number.isSafeInteger(value) ? String(value) : value
  if (typeof text !== 'string' || !/^(?:0|[1-9][0-9]*)$/.test(text) || BigInt(text) > maximum)
    throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' })
  return text
}
export function rpcRecord(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' })
  return value as Record<string, unknown>
}
export function readJson(text: string) {
  return rpcRecord(
    JSON.parse(text, (_key, value: unknown, context?: { source: string }) =>
      typeof value === 'number' && context ? context.source : value,
    ),
  )
}
