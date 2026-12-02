import { it, expect, vi } from 'vitest'
import { readAllowance } from './allowance.js'
import type { TokenAllowanceInput } from './types.js'
const evm = '0x1111111111111111111111111111111111111111'
const tron = 'TJRabPrwbZy45sbavfcjinPJC18kjpRTv8'
it.each(['token', 'owner', 'spender'] as const)('rejects a wrong-family %s before reading permission', async field => {
 const readTokenAllowance = vi.fn(async () => '123')
 for (const family of ['evm', 'tron'] as const) {
  const address = family === 'evm' ? evm : tron
  const input: TokenAllowanceInput = { family, chainGid: family === 'evm' ? 'eip155:1' : 'tron:728126428', token: address, owner: address, spender: address }
  await expect(readAllowance({ ...input, [field]: family === 'evm' ? tron : evm }, { readTokenAllowance })).rejects.toMatchObject({ code: 'invalid-input' })
 }
 expect(readTokenAllowance).not.toHaveBeenCalled()
})
it('rejects a corrupted Tron checksum before reading permission', async () => {
 const readTokenAllowance = vi.fn(async () => '123')
 await expect(readAllowance({ family: 'tron', chainGid: 'tron:728126428', token: tron, owner: `${tron.slice(0, -1)}9`, spender: tron }, { readTokenAllowance })).rejects.toMatchObject({ code: 'invalid-input' })
 expect(readTokenAllowance).not.toHaveBeenCalled()
})
