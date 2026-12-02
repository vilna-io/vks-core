import { expect, it } from 'vitest'
import { prepareEvm } from './prepare.js'
import { EvmRpcError } from './rpc.js'
import { input, node } from './evm-test.fixtures.js'
it.each(['rpc', 'revert', 'unsupported', 'http', 'network', 'malformed', 'timeout'] as const)('retains safe estimate-stage category %s for manual-gas eligibility', async category => {
 const { deps } = node()
 deps.rpc.estimate = async () => { throw new EvmRpcError(category, 'unsafe provider message') }
 await expect(prepareEvm(input(), deps)).rejects.toMatchObject({ code: category === 'revert' ? 'prerequisite-failed' : 'source-unavailable', details: { stage: 'gas-estimate', category } })
})
it('does not label a balance read failure as a gas-estimate override opportunity', async () => {
 const { deps } = node()
 deps.rpc.balance = async () => { throw new EvmRpcError('network', 'unsafe provider message') }
 try { await prepareEvm(input(), deps); throw new Error('Expected rejection') }
 catch (error) { expect(error).toMatchObject({ code: 'source-unavailable', details: { reason: 'network' } }); expect(error).not.toHaveProperty('details.stage') }
})
