import { describe, expect, it } from 'vitest'
import { createEvmRpc, EvmEstimateError, parseQuantity } from './rpc.js'
import { node } from './evm-test.fixtures.js'
describe('EVM preparation RPC', () => {
  it('reads exact pending nonce, balances and next-block EIP1559 fees', async () => {
    const { calls: requests, reader } = node({ eth_chainId: '0xaa36a7', eth_getTransactionCount: '0x20000000000001', eth_getBalance: '0x20000000000002', eth_feeHistory: { baseFeePerGas: ['0x10', '0x20'] }, eth_maxPriorityFeePerGas: '0x3' })
    const rpc = createEvmRpc('https://rpc.example', reader)
    expect(await rpc.chainId()).toBe('eip155:11155111')
    expect(await rpc.nonce('0x' + '1'.repeat(40))).toBe('9007199254740993')
    expect(await rpc.balance('0x' + '1'.repeat(40))).toBe('9007199254740994')
    expect(await rpc.fees()).toEqual({ max_fee_per_gas: '67', max_priority_fee_per_gas: '3' })
    expect(requests.find(r => r.method === 'eth_getTransactionCount')?.params[1]).toBe('pending')
    expect(requests.find(r => r.method === 'eth_feeHistory')?.params).toEqual(['0x1', 'pending', []])
  })
  it('observes pending base fee without a priority-fee suggestion', async () => {
    const { calls: requests, reader } = node({ eth_feeHistory: { baseFeePerGas: ['0x10', '0x20'] } })
    const rpc = createEvmRpc('https://rpc.example', reader)
    expect(await rpc.baseFee()).toBe('32')
    expect(requests).toEqual([{ jsonrpc: '2.0', id: 1, method: 'eth_feeHistory', params: ['0x1', 'pending', []] }])
  })
  it.each(['42', '0x', '0x00', '0x01', '0xgg', 42, null])('rejects malformed quantity %s', value => {
    expect(() => parseQuantity(value)).toThrow()
  })
  it('reads storage as a 32-byte word and code as whole bytes', async () => {
    const { reader, results } = node({ eth_getStorageAt: '0x' + '0'.repeat(63) + '7', eth_getCode: '0xef0100' })
    const rpc = createEvmRpc('https://rpc.example', reader)
    expect(await rpc.storage('0x' + '1'.repeat(40), '0x' + '0'.repeat(64))).toBe('7')
    expect(await rpc.code('0x' + '1'.repeat(40))).toBe('0xef0100')
    Object.assign(results, { eth_getCode: '0x1', eth_getStorageAt: '0x7' })
    await expect(rpc.code('0x' + '1'.repeat(40))).rejects.toThrow()
    await expect(rpc.storage('0x' + '1'.repeat(40), '0x' + '0'.repeat(64))).rejects.toThrow()
  })
  it('reads an exact uint256 token balance with balanceOf at pending', async () => {
    const { calls: requests, reader } = node({ eth_call: `0x${'f'.repeat(64)}` })
    const rpc = createEvmRpc('https://rpc.example', reader)
    expect(
      await rpc.tokenBalance(
        `0x${'2'.repeat(40)}`,
        `0x${'1'.repeat(40)}`,
      ),
    ).toBe(((1n << 256n) - 1n).toString())
    expect(requests.find(request => request.method === 'eth_call')?.params).toEqual([
      {
        to: `0x${'2'.repeat(40)}`,
        data: `0x70a08231${'1'.repeat(40).padStart(64, '0')}`,
      },
      'pending',
    ])
  })
  it.each(['0x', '0x01', `0x${'0'.repeat(66)}`])(
    'rejects malformed token balance word %s',
    async result => {
      const { reader } = node({ eth_call: result })
      await expect(
        createEvmRpc('https://rpc.example', reader).tokenBalance(
          `0x${'2'.repeat(40)}`,
          `0x${'1'.repeat(40)}`,
        ),
      ).rejects.toMatchObject({ kind: 'malformed' })
    },
  )
})
it('marks only failures from the estimate boundary with typed provenance', async () => {
  const readRpcText = async (_url: string, init: RequestInit) => {
    const request = JSON.parse(init.body as string) as { id: number }
    return JSON.stringify({ jsonrpc: '2.0', id: request.id, error: { code: -32000, message: 'estimate unavailable' } })
  }
  const rpc = createEvmRpc('https://rpc.example', readRpcText)
  await expect(rpc.estimate({ from: '0x' + '1'.repeat(40), to: '0x' + '2'.repeat(40), value: '0x0', data: '0x' })).rejects.toBeInstanceOf(EvmEstimateError)
  await expect(rpc.chainId()).rejects.not.toBeInstanceOf(EvmEstimateError)
})
it('rejects an ambiguous result and error envelope', async () => {
  const readRpcText = async (_url: string, init: RequestInit) => {
    const request = JSON.parse(init.body as string) as { id: number }
    return JSON.stringify({ jsonrpc: '2.0', id: request.id, result: '0x5208', error: { code: -32601, message: 'unsupported' } })
  }
  await expect(createEvmRpc('https://rpc.example', readRpcText).estimate({ from: '0x' + '1'.repeat(40), to: '0x' + '2'.repeat(40), value: '0x0', data: '0x' })).rejects.toMatchObject({ kind: 'malformed' })
})
