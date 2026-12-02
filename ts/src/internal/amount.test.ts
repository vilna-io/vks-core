import { describe, expect, it } from 'vitest'
import { exactAmount, fromBaseUnits, parseActionAmount, toBaseUnits } from './amount.js'
import { addressOnChain, assetOnChain, parseAssetId, parseChainId, rawAssetAmount } from './identifiers.js'
describe('exact amounts and context', () => {
 it('retains every raw digit at 18 decimals', () => {
  expect(exactAmount('100000000000000001', 18)).toEqual({ rawAmount: '100000000000000001', displayAmount: '0.100000000000000001' })
  expect(toBaseUnits('0.100000000000000001', 18)).toBe('100000000000000001')
  expect(fromBaseUnits('100000000000000001', 18)).toBe('0.100000000000000001')
 })
 it('preserves positive transfers and explicit zero authorization policy', () => {
  expect(parseActionAmount('0', 18, 'transfer')).toBeNull()
  expect(parseActionAmount('0', 18, 'approve')).toBe('0')
  expect(parseActionAmount(' 1,25 ', 2, 'transfer')).toBe('125')
  expect(toBaseUnits('1.001', 2)).toBeNull()
  expect(toBaseUnits('1e18', 18)).toBeNull()
  expect(fromBaseUnits('1', 65)).toBeNull()
 })
 it('does not invent decimals or symbol without metadata', () => {
  expect(exactAmount('100000000000000001')).toEqual({ rawAmount: '100000000000000001' })
  expect(rawAssetAmount('eip155:1', 'eip155:1/erc20:0x1234', '0xrecipient', '100000000000000001')).toEqual({ chainGid: 'eip155:1', assetGid: 'eip155:1/erc20:0x1234', address: '0xrecipient', rawAmount: '100000000000000001' })
 })
 it('cannot relabel an asset or address to a different network', () => {
  expect(assetOnChain('eip155:1/slip44:60', 'eip155:11155111')).toBe(false)
  expect(addressOnChain('eip155:1:0x1234', 'eip155:11155111')).toBeNull()
  expect(() => rawAssetAmount('eip155:11155111', 'eip155:1/slip44:60', 'address', '1')).toThrow()
  expect(addressOnChain('eip155:1:0x1234', 'eip155:1')).toBe('0x1234')
 })
 it('uses CAIP grammar without catalogue policy', () => {
  expect(parseChainId('eip155:1')).toEqual({ namespace: 'eip155', reference: '1' })
  expect(parseAssetId('eip155:1/slip44:60')).toEqual({ chainId: 'eip155:1', namespace: 'slip44', reference: '60' })
  for (const value of ['x:1', 'eip155:', 'eip155:1/extra']) expect(parseChainId(value)).toBeNull()
  expect(parseAssetId('eip155:1/erc20:')).toBeNull()
 })
})
