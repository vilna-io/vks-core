import { describe, expect, it } from 'vitest'
import { maximumEvm } from './prepare.js'
import { maximumRequest, node, sponsor, to } from './evm-test.fixtures.js'
describe('amount-free EVM Maximum', () => {
 it('retains known zero without estimating and seeds native calculation with exactly one wei', async () => {
  const zero = node({ eth_getBalance: '0x0' })
  await expect(maximumEvm(maximumRequest(), zero.deps)).resolves.toMatchObject({ state: 'unavailable', funds: { balanceBase: '0' } })
  expect(zero.calls.some(call => call.method === 'eth_estimateGas')).toBe(false)
  const fixture = node({ eth_getBalance: '0x989680' })
  await expect(maximumEvm(maximumRequest(), fixture.deps)).resolves.toMatchObject({ state: 'ready', principal: { maximumBase: '8241250' }, fee: { reserveBase: '1758750' } })
  expect(fixture.calls.filter(call => call.method === 'eth_estimateGas').map(call => call.params[0])).toEqual([
   { from: maximumRequest().sourceAddress.toLowerCase(), to, value: '0x1', data: '0x' },
   { from: maximumRequest().sourceAddress.toLowerCase(), to, value: '0x7dc062', data: '0x' },
  ])
 })
 it.each([false, true])('bounds native reserve refinement to three estimates (continued growth=%s)', async grows => {
  const fixture = node({ eth_getBalance: '0x989680' })
  let count = 0
  fixture.deps.rpc.estimate = async () => (grows ? ['21000', '22000', '23000'] : ['21000', '22000', '22000'])[count++]!
  const result = await maximumEvm(maximumRequest(), fixture.deps)
  expect(count).toBe(3)
  if (grows) expect(result).toMatchObject({ state: 'unavailable', reason: 'unavailable-estimate', funds: { balanceBase: '10000000' } })
  else expect(result).toMatchObject({ state: 'ready', principal: { maximumBase: '8157500' }, fee: { reserveBase: '1842500' } })
 })
 it('requires separate native fee funds for exact token holdings', async () => {
  const { deps } = node({ eth_call: '0x' + '0020000000000001'.padStart(64, '0'), eth_getBalance: '0x1ad3b0' })
  await expect(maximumEvm(maximumRequest({ asset: { kind: 'token', contract: to } }), deps)).resolves.toMatchObject({ state: 'unavailable', reason: 'insufficient-fee', funds: { balanceBase: '9007199254740993' } })
 })
 it('returns sponsored principal and pending gas-only payer fees without estimating', async () => {
  const { deps, calls } = node({ eth_getBalance: '0x20000000000001' })
  await expect(maximumEvm(maximumRequest({ payerAddress: sponsor }), deps)).resolves.toMatchObject({ state: 'ready', principal: { maximumBase: '9007199254740993' }, fee: { state: 'pending-ingredient' } })
  expect(calls.some(call => call.method === 'eth_estimateGas')).toBe(false)
 })
 it('requires every estimate to fit an explicit limit', async () => {
  const { deps } = node({ eth_getBalance: '0x989680' })
  let count = 0
  deps.rpc.estimate = async () => ++count === 1 ? '21000' : '22000'
  await expect(maximumEvm(maximumRequest({ gasLimit: '21500' }), deps)).resolves.toMatchObject({ state: 'unavailable', reason: 'unavailable-estimate', funds: { balanceBase: '10000000' } })
  expect(count).toBe(2)
 })
 it('propagates access errors and never invents unavailable balance as zero', async () => {
  const { deps } = node(), denied = new Error('denied')
  deps.rpc.balance = async () => { throw denied }
  await expect(maximumEvm(maximumRequest(), { ...deps, isAccessError: error => error === denied })).rejects.toBe(denied)
  const unavailable = node({ eth_getBalance: null })
  expect(await maximumEvm(maximumRequest(), unavailable.deps)).toEqual({ state: 'unavailable', reason: 'unavailable-balance' })
 })
})
