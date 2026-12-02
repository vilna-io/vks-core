import type { BitcoinCoin } from '../../contracts/preparation.js'
import type { BitcoinFeeRate } from './types.js'
import { ActionPreparationError } from '../../contracts/preparation.js'
export type { BitcoinCoin } from '../../contracts/preparation.js'
export function bitcoinSpendSupported(format: string) {
  return ['p2wpkh', 'p2wpkh-testnet', 'p2sh', 'p2sh-testnet'].includes(format)
}
export function bitcoinInputSize(format: string) {
  switch (format) {
    case 'p2wpkh':
    case 'p2wpkh-testnet':
      return 68
    case 'p2sh':
    case 'p2sh-testnet':
      return 91
    default:
      throw new Error('Bitcoin input format unsupported by pinned core')
  }
}
export function bitcoinVirtualSize(
  count: number,
  inputSize: number,
  recipientSize: number,
  changeSize: number,
) {
  return Math.ceil(
    (38 + (count < 253 ? 1 : 3) * 4) / 4 + count * inputSize + recipientSize + changeSize,
  )
}
export function bitcoinDust(outputSize: number) {
  return BigInt(3 * (outputSize + 41 + (outputSize === 31 || outputSize === 43 ? 26 : 107)))
}
export function bitcoinMaximumPlan(
  coins: readonly BitcoinCoin[],
  rate: BitcoinFeeRate,
  format: string,
  recipientSize: number,
) {
  if (coins.length === 0 || coins.length > 500)
    throw new Error('Bitcoin requires 1–500 inputs')
  if (rate.numerator < rate.denominator || rate.denominator <= 0n)
    throw new Error('Invalid Bitcoin fee rate')
  const seen = new Set<string>()
  let sum = 0n
  for (const coin of coins) {
    const key = `${coin.txid}:${String(coin.vout)}`
    if (seen.has(key)) throw new Error('Duplicate Bitcoin outpoint')
    seen.add(key)
    if (!/^[1-9][0-9]*$/.test(coin.amount)) throw new Error('Invalid Bitcoin input amount')
    sum += BigInt(coin.amount)
    if (sum > 2100000000000000n) throw new Error('Bitcoin input sum exceeds bound')
  }
  const virtualSize = bitcoinVirtualSize(
    coins.length,
    bitcoinInputSize(format),
    recipientSize,
    0,
  )
  const fee =
    (BigInt(virtualSize) * rate.numerator + rate.denominator - 1n) / rate.denominator
  const maximum = sum - fee
  if (maximum <= 0n) throw new Error('Bitcoin maximum must be positive')
  if (maximum < bitcoinDust(recipientSize)) throw new Error('Bitcoin maximum is dust')
  return Object.freeze({
    fee: fee.toString(),
    maximum: maximum.toString(),
    inputSum: sum.toString(),
    virtualSize,
    confirmation: 'unknown' as const,
  })
}
export interface BitcoinSpendPlan {
  readonly inputs: readonly BitcoinCoin[]
  readonly fee: string
  readonly change: string
  readonly inputSum: string
  readonly virtualSize: number
  readonly confirmation: 'unknown'
}
/** Legacy largest-first algorithm, adapted to exact rational rates and unknown confirmations. */
export function selectBitcoinCoins(
  coins: readonly BitcoinCoin[],
  amount: string,
  rate: BitcoinFeeRate,
  format: string,
  recipientSize: number,
  manual = false,
): BitcoinSpendPlan {
  const inputSize = bitcoinInputSize(format)
  const changeSize = inputSize === 68 ? 31 : 32
  const value = BigInt(amount)
  if (value < bitcoinDust(recipientSize)) throw new Error('Bitcoin recipient amount is dust')
  if (rate.numerator < rate.denominator || rate.denominator <= 0n)
    throw new Error('Invalid Bitcoin fee rate')
  const seen = new Set<string>()
  for (const coin of coins) {
    const key = `${coin.txid}:${String(coin.vout)}`
    if (seen.has(key)) throw new Error('Duplicate Bitcoin outpoint')
    seen.add(key)
  }
  if (manual && (coins.length === 0 || coins.length > 500))
    throw new Error('Bitcoin requires 1–500 inputs')
  const sorted = manual
    ? [...coins]
    : [...coins]
        .sort((a, b) =>
          BigInt(a.amount) < BigInt(b.amount) ? 1 : BigInt(a.amount) > BigInt(b.amount) ? -1 : 0,
        )
        .slice(0, 500)
  const feeFor = (count: number) =>
    (BigInt(bitcoinVirtualSize(count, inputSize, recipientSize, changeSize)) * rate.numerator +
      rate.denominator -
      1n) /
    rate.denominator
  const noChangeFeeFor = (count: number) =>
    (BigInt(bitcoinVirtualSize(count, inputSize, recipientSize, 0)) * rate.numerator +
      rate.denominator -
      1n) /
    rate.denominator
  const inputs: BitcoinCoin[] = []
  let sum = 0n
  for (const coin of sorted) {
    inputs.push(coin)
    sum += BigInt(coin.amount)
    if (!manual && sum >= value + feeFor(inputs.length)) break
  }
  const noChangeFee = noChangeFeeFor(inputs.length)
  if (inputs.length && value === sum - noChangeFee)
    return {
      inputs,
      fee: noChangeFee.toString(),
      change: '0',
      inputSum: sum.toString(),
      virtualSize: bitcoinVirtualSize(inputs.length, inputSize, recipientSize, 0),
      confirmation: 'unknown' as const,
    }
  let fee = feeFor(inputs.length)
  if (!inputs.length || sum < value + fee)
    throw new ActionPreparationError('prerequisite-failed', { reason: 'insufficient-funds' })
  let change = sum - value - fee
  if (change < bitcoinDust(changeSize)) {
    fee += change
    change = 0n
  }
  return {
    inputs,
    fee: fee.toString(),
    change: change.toString(),
    inputSum: sum.toString(),
    virtualSize: bitcoinVirtualSize(
      inputs.length,
      inputSize,
      recipientSize,
      change === 0n ? 0 : changeSize,
    ),
    confirmation: 'unknown' as const,
  }
}
