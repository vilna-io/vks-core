import type { DisplayContext } from './types.js'
export function isDecimalInteger(value: unknown): value is string { return typeof value === 'string' && /^[0-9]+$/u.test(value) }
export function rawAndHuman(amount: string, decimals: number, symbol: string, rawUnit?: string): string {
  if (!isDecimalInteger(amount) || !Number.isSafeInteger(decimals) || decimals < 0 || decimals > 255) return amount
  const value = BigInt(amount), base = 10n ** BigInt(decimals)
  const fraction = (value % base).toString().padStart(decimals, '0').replace(/0+$/u, '')
  const human = decimals === 0 || fraction === '' ? (value / base).toString() : `${value / base}.${fraction}`
  return `${human} ${symbol} (${amount}${rawUnit === undefined ? '' : ` ${rawUnit}`})`
}
export function assetAmount(amount: string, context: DisplayContext, contract?: string): string {
  const key = contract === undefined ? 'native' : context.chainGid.startsWith('eip155:') ? contract.toLowerCase() : contract
  const metadata = context.assets[`${context.chainGid}:${key}`]
  return metadata === undefined ? amount : rawAndHuman(amount, metadata.decimals, metadata.symbol, metadata.rawUnit)
}
export const FEE_RATE_WARNING_SAT_PER_VBYTE = 100n
export function feeRateReading(fee: string, vsize: number): { text: string; aboveThreshold: boolean } | undefined {
  if (!isDecimalInteger(fee) || !Number.isSafeInteger(vsize) || vsize <= 0) return undefined
  const f = BigInt(fee), v = BigInt(vsize), threshold = FEE_RATE_WARNING_SAT_PER_VBYTE * 10n
  const aboveThreshold = f > FEE_RATE_WARNING_SAT_PER_VBYTE * v
  const nearest = (f * 20n + v) / (v * 2n)
  const tenths = aboveThreshold ? (nearest > threshold ? nearest : threshold + 1n) : (nearest < threshold ? nearest : threshold)
  return { text: `${tenths / 10n}.${tenths % 10n}`, aboveThreshold }
}
export function isVoutInRange(vout: number): boolean { return !Object.is(vout, -0) && Number.isSafeInteger(vout) && vout >= 0 && vout <= 4_294_967_295 }
