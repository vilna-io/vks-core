import type { EvmMaximumInput, RpcTextReader } from '../../contracts/preparation.js'
import type { EvmMaximumDeps, EvmPreparationDeps, EvmPreparationInput } from './prepare.js'
import { createEvmRpc } from './rpc.js'
import { EVM_DELEGATE_ADDRESS, HANDLE_OPS_VECTOR } from './evm-ingredient.fixtures.js'
export const chain = 'eip155:11155111'
export const source = HANDLE_OPS_VECTOR.account
export const sponsor = HANDLE_OPS_VECTOR.sponsor
export const to = '0x' + '3'.repeat(40)
export const delegate = { address: EVM_DELEGATE_ADDRESS, nonceSlot: '0x' + '0'.repeat(64) }
export function input(overrides: Partial<EvmPreparationInput> = {}): EvmPreparationInput {
 return { chainGid: chain, sourceAddress: source, action: { kind: 'transfer', to, amount: '1000000000000000000', payment: { mode: 'self' } }, ...overrides }
}
export function maximumRequest(overrides: Partial<EvmMaximumInput> = {}): EvmMaximumInput {
 return { chainGid: chain, sourceAddress: source, payerAddress: source, asset: { kind: 'native' }, recipient: to, ...overrides }
}
export function node(overrides: Record<string, unknown> = {}) {
 const calls: { method: string; params: unknown[] }[] = []
 const results: Record<string, unknown> = { eth_chainId: '0xaa36a7', eth_getTransactionCount: '0x1', eth_getBalance: '0x3635c9adc5dea00000', eth_sponsorBalance: '0x3635c9adc5dea00000', eth_getCode: '0x', eth_delegateCode: '0x6000', eth_getStorageAt: '0x' + '0'.repeat(64), eth_feeHistory: { baseFeePerGas: ['0x10', '0x20'] }, eth_maxPriorityFeePerGas: '0x3', eth_estimateGas: '0x5208', eth_call: '0x' + 'f'.repeat(64), eth_tokenCode: '0x6000', ...overrides }
 const reader: RpcTextReader = async (_url, init) => {
  const req = JSON.parse(String(init.body)) as { id: number; method: string; params: unknown[] }
  calls.push(req)
  const address = typeof req.params[0] === 'string' ? req.params[0].toLowerCase() : ''
  const key = req.method === 'eth_getCode' && address === delegate.address.toLowerCase() ? 'eth_delegateCode' : req.method === 'eth_getCode' && address === to ? 'eth_tokenCode' : req.method === 'eth_getBalance' && address === sponsor.toLowerCase() ? 'eth_sponsorBalance' : req.method
  const result = results[key]
  return JSON.stringify(result instanceof Error ? { jsonrpc: '2.0', id: req.id, error: { code: result.message === 'revert' ? 3 : -32601, message: result.message } } : { jsonrpc: '2.0', id: req.id, result })
 }
 const deps: EvmPreparationDeps & EvmMaximumDeps = { chainGid: chain, sourceId: 'test-rpc', nativeAssetGid: `${chain}/slip44:1`, delegate, now: () => 123456, rpc: createEvmRpc('https://rpc.example', reader) }
 return { calls, results, deps, reader }
}
