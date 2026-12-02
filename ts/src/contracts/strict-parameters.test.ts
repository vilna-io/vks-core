import { expect, it } from 'vitest'
import { parseActionParameters, readActionParameters, sameActionParameters } from './parameters.js'
const to = '0x1234567890abcdef1234567890abcdef12345678'
const payment = { mode: 'self', nonce: '0', gas_limit: '21000', max_fee_per_gas: '10', max_priority_fee_per_gas: '1' }
const call = { family: 'evm', action: { kind: 'contract_call', to, value: '0', data: '0xAbCd', payment } }
it('separates strict requests from additive response metadata recursively', () => {
 const extended = { ...call, action: { ...call.action, payment: { ...payment, future: true } } }
 expect(parseActionParameters(extended)).toMatchObject({ ok: false, issues: [{ path: ['action', 'payment', 'future'] }] })
 expect(readActionParameters(extended)).toEqual(call)
})
it('owns and recursively freezes accepted parameters without normalizing signed values', () => {
 const parsed = parseActionParameters(call)
 expect(parsed.ok).toBe(true)
 if (!parsed.ok) return
 expect(parsed.parameters).toEqual(call)
 expect(Object.isFrozen(parsed.parameters.action)).toBe(true)
 if ('payment' in parsed.parameters.action) expect(Object.isFrozen(parsed.parameters.action.payment)).toBe(true)
 expect(parsed.parameters.action).not.toBe(call.action)
})
it('compares call bytes case and numeric values, not object order', () => {
 const left = readActionParameters(call)!
 const right = readActionParameters({ ...call, action: { ...call.action, value: '00', data: '0xabcd' } })!
 expect(sameActionParameters(left, right)).toBe(true)
 expect(sameActionParameters(left, readActionParameters({ ...call, action: { ...call.action, data: '0xabce' } })!)).toBe(false)
})
it('never treats Bitcoin byte strings as decimal quantities or collapses outputs', () => {
 const left = readActionParameters({ family: 'bitcoin', action: { kind: 'transaction', version: 2, lock_time: 0, inputs: [{ txid: '0'.repeat(64), vout: 0, amount: '1000', script_pubkey: '00', sequence: 0 }], outputs: [{ amount: '0', script_pubkey: '00' }] } })!
 const right = readActionParameters({ ...left, action: { ...left.action, outputs: [{ amount: '0', script_pubkey: '0000' }] } })!
 expect(sameActionParameters(left, right)).toBe(false)
})
