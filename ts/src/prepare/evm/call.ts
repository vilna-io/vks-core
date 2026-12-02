import type { EvmParameters } from '../../contracts/models.js'
import { decodeIngredient } from './codec.js'
import { evmAddress, type EvmEstimateCall } from './rpc.js'

export function quantity(value: string) { return `0x${BigInt(value).toString(16)}` }
export function word(value: string) { return BigInt(value).toString(16).padStart(64, '0') }

export function encodedTransferCall(
  sourceAddress: string,
  recipient: string,
  amount: string,
  kind: 'transfer' | 'erc20_transfer' | 'erc20_approve',
  token?: string,
): EvmEstimateCall {
  if (kind === 'transfer') return { from: sourceAddress, to: evmAddress(recipient), value: quantity(amount), data: '0x' }
  if (!token) throw new Error('Token contract missing')
  const selector = kind === 'erc20_approve' ? '095ea7b3' : 'a9059cbb'
  return { from: sourceAddress, to: evmAddress(token), value: '0x0', data: `0x${selector}${evmAddress(recipient).slice(2).padStart(64, '0')}${word(amount)}` }
}

/** Forward-encode the retained source action; never classify a sponsor's opaque call. */
export function matchesEvmSourceCall(rawTx: string, expected: EvmParameters['action'], sourceAddress: string): boolean {
  if (expected.kind !== 'transfer' && expected.kind !== 'erc20_transfer' && expected.kind !== 'erc20_approve' && expected.kind !== 'contract_call') return false
  const signed = decodeIngredient(rawTx).action
  if (!signed) return false
  const call = expected.kind === 'contract_call'
    ? { from: sourceAddress, to: evmAddress(expected.to), value: quantity(expected.value), data: expected.data.toLowerCase() }
    : encodedTransferCall(sourceAddress, expected.kind === 'erc20_approve' ? expected.spender : expected.to, expected.amount, expected.kind, expected.kind === 'transfer' ? undefined : expected.token)
  const data = call.data.slice(2)
  const packed = `${call.to.slice(2)}${word(call.value)}${word(String(data.length / 2))}${data}`
  return signed.userOps === packed
}
