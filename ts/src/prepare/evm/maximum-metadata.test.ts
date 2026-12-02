import { expect, it } from 'vitest'
import { maximumEvm } from './prepare.js'
import { maximumRequest, node, to, chain } from './evm-test.fixtures.js'
it('retains known principal funds when native fee identity is unavailable, without inventing metadata', async () => {
 const { nativeAssetGid: _, ...deps } = node({ eth_getBalance: '0x989680', eth_call: '0x' + '0020000000000001'.padStart(64, '0') }).deps
 const native = await maximumEvm(maximumRequest(), deps)
 expect(native).toEqual({ state: 'unavailable', reason: 'unavailable-estimate', funds: { balanceBase: '10000000' } })
 expect(await maximumEvm(maximumRequest({ asset: { kind: 'token', contract: to } }), deps)).toMatchObject({ state: 'unavailable', reason: 'unavailable-estimate', funds: { assetGid: `${chain}/erc20:${to}`, balanceBase: '9007199254740993' } })
})
