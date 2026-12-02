import { expect, it } from 'vitest'
import { matchesEvmSourceCall } from './call.js'
import { INGREDIENT_VECTORS, HANDLE_OPS_VECTOR, hexToBase64 } from './evm-ingredient.fixtures.js'
it('matches explicit generic native value and data rather than transfer defaults', () => {
 const raw = hexToBase64(INGREDIENT_VECTORS.laterTransferHex)
 const packed = HANDLE_OPS_VECTOR.userOpsHex
 const action = { kind: 'contract_call' as const, to: `0x${packed.slice(0, 40)}`, value: BigInt(`0x${packed.slice(40, 104)}`).toString(), data: '0x', payment: { mode: 'sponsored' as const, sponsor: HANDLE_OPS_VECTOR.sponsor, delegate_nonce: '0' } }
 expect(matchesEvmSourceCall(raw, action, HANDLE_OPS_VECTOR.account)).toBe(true)
 expect(matchesEvmSourceCall(raw, { ...action, value: '0' }, HANDLE_OPS_VECTOR.account)).toBe(false)
 expect(matchesEvmSourceCall(raw, { ...action, data: '0xab' }, HANDLE_OPS_VECTOR.account)).toBe(false)
})
