import { describe, expect, it } from 'vitest'
import { assetAmount, feeRateReading, isVoutInRange, rawAndHuman } from './format.js'
describe('exact transaction display arithmetic', () => {
  it('preserves integers above double precision and trims only fractional zeros', () => {
    expect(rawAndHuman('100000000000000001', 18, 'COIN')).toBe('0.100000000000000001 COIN (100000000000000001)')
    expect(rawAndHuman('0', 6, 'TRX', 'sun')).toBe('0 TRX (0 sun)')
    expect(rawAndHuman('10000000', 6, 'USDC')).toBe('10 USDC (10000000)')
    expect(rawAndHuman('123', 0, 'X')).toBe('123 X (123)')
  })
  it('does not default other EVM networks to ETH', () => {
    expect(assetAmount('1000000', { chainGid: 'eip155:123', assets: {} })).toBe('1000000')
    expect(assetAmount('1000000', { chainGid: 'eip155:123', assets: { 'eip155:123:native': { symbol: 'API', decimals: 6 } } })).toBe('1 API (1000000)')
  })
  it.each([['100000', 1000, '100.0', false], ['100001', 1000, '100.1', true], ['99999', 1000, '100.0', false], ['560', 141, '4.0', false]] as const)('keeps displayed rate and exact warning aligned for %s/%s', (fee, vsize, text, aboveThreshold) => {
    expect(feeRateReading(fee, vsize)).toEqual({ text, aboveThreshold })
  })
  it.each([['bad', 100], ['100', 0], ['100', -1], ['100', 1.5], ['100', Number.NaN]] as const)('does not invent a fee rate for %s/%s', (fee, vsize) => expect(feeRateReading(fee, vsize)).toBeUndefined())
  it('refuses rounded, negative and negative-zero outpoint indices', () => {
    for (const value of [-0, -1, 4294967296, 0.5, Number.MAX_SAFE_INTEGER + 1]) expect(isVoutInRange(value)).toBe(false)
    expect(isVoutInRange(4294967295)).toBe(true)
  })
})
