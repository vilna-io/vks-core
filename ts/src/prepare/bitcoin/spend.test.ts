import { expect, it } from 'vitest'
import { bitcoinMaximumPlan, selectBitcoinCoins, bitcoinInputSize } from './spend.js'
import { bitcoinFeeRate } from './rpc.js'
const coin = (index = 0, amount = '100000') => ({
  txid: 'a'.repeat(64),
  vout: index,
  amount,
  script_pubkey: `0014${'11'.repeat(20)}`,
  confirmation: 'unknown' as const,
})
it('ports legacy signed-size and largest-first change golden with exact rational fee', () => {
  const plan = selectBitcoinCoins(
    [coin(0), coin(1, '50000')],
    '120000',
    bitcoinFeeRate('0.0001'),
    'p2wpkh',
    43,
  )
  expect(plan).toMatchObject({ fee: '2210', change: '27790', virtualSize: 221 })
  expect(
    selectBitcoinCoins([coin(0)], '98500', bitcoinFeeRate('0.00010001'), 'p2wpkh', 31),
  ).toMatchObject({ fee: '1500', change: '0' })
})
it('preserves fractional BTC/kvB exactly, floors to >=1 and rounds total fee up', () => {
  expect(bitcoinFeeRate('0.000015001')).toEqual({
    numerator: 1500100000n,
    denominator: 1000000000n,
  })
  expect(bitcoinFeeRate('1.001e-5')).toEqual({
    numerator: 100100000n,
    denominator: 100000000n,
  })
  expect(bitcoinFeeRate('0.0000001')).toEqual({ numerator: 1n, denominator: 1n })
  expect(() => bitcoinFeeRate('0')).toThrow()
  expect(() => bitcoinFeeRate(undefined)).toThrow()
  expect(
    selectBitcoinCoins([coin()], '50000', bitcoinFeeRate('0.000015001'), 'p2wpkh', 31).fee,
  ).toBe('212')
})
it('enforces source-backed formats, recipient dust and manual-input cap', () => {
  for (const format of ['p2sh', 'p2sh-testnet']) expect(bitcoinInputSize(format)).toBe(91)
  for (const format of ['p2wpkh', 'p2wpkh-testnet']) expect(bitcoinInputSize(format)).toBe(68)
  for (const format of ['p2pkh', 'p2wsh', 'p2tr'])
    expect(() => bitcoinInputSize(format)).toThrow('unsupported')
  expect(() =>
    selectBitcoinCoins([coin()], '293', bitcoinFeeRate('0.00001'), 'p2wpkh', 31),
  ).toThrow('dust')
  expect(() =>
    selectBitcoinCoins([coin(), coin()], '1000', bitcoinFeeRate('0.00001'), 'p2wpkh', 31),
  ).toThrow('Duplicate')
  expect(() =>
    selectBitcoinCoins(
      Array.from({ length: 501 }, (_, i) => coin(i, '1000')),
      '490000',
      bitcoinFeeRate('0.00001'),
      'p2wpkh',
      31,
      true,
    ),
  ).toThrow('500')
})
it('computes an exact one-output maximum across the 252/253 compact-size boundary', () => {
  const rate = { numerator: 3n, denominator: 2n }
  const plan252 = bitcoinMaximumPlan(Array.from({ length: 252 }, (_, i) => coin(i, '1000')), rate, 'p2wpkh', 31)
  const plan253 = bitcoinMaximumPlan(Array.from({ length: 253 }, (_, i) => coin(i, '1000')), rate, 'p2wpkh', 31)
  expect(plan252).toMatchObject({ inputSum: '252000', virtualSize: 17178, fee: '25767', maximum: '226233' })
  expect(plan253).toMatchObject({ inputSum: '253000', virtualSize: 17248, fee: '25872', maximum: '227128' })
})
it('rounds a fractional one-output Maximum fee up instead of truncating it', () => {
  expect(
    bitcoinMaximumPlan(
      [coin()],
      { numerator: 1500100000n, denominator: 1000000000n },
      'p2wpkh',
      31,
    ),
  ).toMatchObject({ virtualSize: 110, fee: '166', maximum: '99834' })
})
it('requires 1–500 unique bounded inputs and a non-dust positive maximum', () => {
  const rate = { numerator: 1n, denominator: 1n }
  expect(() => bitcoinMaximumPlan([], rate, 'p2wpkh', 31)).toThrow('1–500')
  expect(() => bitcoinMaximumPlan(Array.from({ length: 501 }, (_, i) => coin(i)), rate, 'p2wpkh', 31)).toThrow('1–500')
  expect(() => bitcoinMaximumPlan([coin(), coin()], rate, 'p2wpkh', 31)).toThrow('Duplicate')
  expect(() => bitcoinMaximumPlan([coin(0, '109')], rate, 'p2wpkh', 31)).toThrow('positive')
  expect(() => bitcoinMaximumPlan([coin(0, '403')], rate, 'p2wpkh', 31)).toThrow('dust')
  expect(bitcoinMaximumPlan([coin(0, '404')], rate, 'p2wpkh', 31).maximum).toBe('294')
  expect(() => bitcoinMaximumPlan([coin(0, '2100000000000001')], rate, 'p2wpkh', 31)).toThrow('bound')
  expect(() => bitcoinMaximumPlan(Array.from({ length: 500 }, (_, i) => coin(i, '1000')), rate, 'p2wpkh', 31))
    .not.toThrow()
})
it('accepts an exact manual no-change amount through ordinary selection', () => {
  expect(selectBitcoinCoins([coin()], '99890', { numerator: 1n, denominator: 1n }, 'p2wpkh', 31, true))
    .toMatchObject({ fee: '110', change: '0', inputSum: '100000', virtualSize: 110 })
})
