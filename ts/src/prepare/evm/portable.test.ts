import { expect, it } from 'vitest'
import { prepareEvm } from './prepare.js'
import type { EvmPreparationDeps } from './prepare.js'
const sourceAddress = '0x1111111111111111111111111111111111111111'
const to = '0x2222222222222222222222222222222222222222'
function preparationDeps(): EvmPreparationDeps {
 return { chainGid: 'eip155:1', sourceId: 'rpc', now: () => 1, rpc: {
  chainId: async () => 'eip155:1', nonce: async () => '3', code: async () => '0x', balance: async () => '10000000',
  estimate: async () => '21000', baseFee: async () => '1',
  fees: async () => { throw new Error('Explicit fees must not be replaced') },
  tokenBalance: async () => { throw new Error('Native calls must not read token balances') },
  storage: async () => { throw new Error('Self-paid calls must not read delegate storage') },
 } }
}
it('preserves every explicit self payment field and opaque call value/data', async () => {
 const deps = preparationDeps()
 const payment = { mode: 'self' as const, nonce: '3', gas_limit: '30000', max_fee_per_gas: '10', max_priority_fee_per_gas: '2' }
 const result = await prepareEvm({ chainGid: 'eip155:1', sourceAddress, action: { kind: 'contract_call', to, value: '7', data: '0xAbCd', payment } }, deps)
 expect(result.parameters.action).toEqual({ kind: 'contract_call', to, value: '7', data: '0xAbCd', payment })
 expect(result.chainGid).toBe('eip155:1')
 expect(result.sourceAddress).toBe(sourceAddress)
 expect(Object.isFrozen(result.parameters.action)).toBe(true)
})
it('does not classify cancellation as a financial failure', async () => {
 await expect(prepareEvm({ chainGid: 'eip155:1', sourceAddress, action: { kind: 'transfer', to, amount: '1', payment: { mode: 'self' } } }, preparationDeps(), { isCurrent: () => false })).rejects.toMatchObject({ name: 'AbortError' })
})
