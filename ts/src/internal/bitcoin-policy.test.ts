import { expect, it } from 'vitest'
import { bitcoinTransactionFacts } from './bitcoin-policy.js'
const input = { txid: 'a'.repeat(64), vout: 0, amount: '10000', script_pubkey: '0014' + '11'.repeat(20), sequence: 0 }
const base = { kind: 'transaction' as const, version: 2, lock_time: 0, inputs: [input], outputs: [{ amount: '9000', script_pubkey: input.script_pubkey }, { amount: '0', script_pubkey: '6a01ab' }] }
it('counts ordered arbitrary outputs using compact sizes and canonical conservative input weight', () => {
 expect(bitcoinTransactionFacts(base)).toEqual({ inputSum: '10000', feeBase: '1000', virtualSize: 122 })
})
it('allows zero unspendable output but rejects zero empty spendable output', () => {
 expect(() => bitcoinTransactionFacts(base)).not.toThrow()
 expect(() => bitcoinTransactionFacts({ ...base, outputs: [{ amount: '9000', script_pubkey: input.script_pubkey }, { amount: '0', script_pubkey: '' }] })).toThrow()
})
it('requires positive fee at least one satoshi per conservative virtual byte', () => {
 expect(() => bitcoinTransactionFacts({ ...base, outputs: [{ amount: '9999', script_pubkey: input.script_pubkey }] })).toThrow()
})
it('does not infer a max fee-rate policy or collapse duplicate outputs', () => {
 const outputs = [{ amount: '1000', script_pubkey: input.script_pubkey }, { amount: '1000', script_pubkey: input.script_pubkey }]
 expect(bitcoinTransactionFacts({ ...base, outputs })).toMatchObject({ feeBase: '8000', virtualSize: 141 })
 expect(outputs).toHaveLength(2)
})
