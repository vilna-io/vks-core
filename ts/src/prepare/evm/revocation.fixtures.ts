import { addr, authorization } from 'micro-eth-signer'
import { hexToBase64 } from './evm-ingredient.fixtures.js'
// Actual EIP-7702 signature with the conventional deterministic test key.
export function signedRevocation() {
  const key = '0x' + '0'.repeat(63) + '1'
  const zero = '0x' + '0'.repeat(40)
  const signature = authorization.sign({ chainId: 11155111n, address: zero, nonce: 2n }, key, false)
  const uint = (value: bigint | number) => BigInt(value).toString(16).padStart(16, '0')
  const fields = [uint(1), uint(0), uint(1), uint(11155111), Array.from(zero, c => c.charCodeAt(0).toString(16)).join(''), uint(2), uint(signature.yParity), signature.r.toString(16).padStart(64, '0'), signature.s.toString(16).padStart(64, '0')]
  const hex = '09' + fields.map(field => (field.length / 2).toString(16).padStart(2, '0') + field).join('')
  return { rawTx: hexToBase64(hex), sourceAddress: addr.fromPrivateKey(key) }
}
