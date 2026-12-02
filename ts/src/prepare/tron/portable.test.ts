import { expect, it } from 'vitest'
import { prepareTron, checkTronPrepared, checkTronSendable, inspectTronParameters } from './index.js'
import type { TronPreparationDeps, TronDraftAction } from './types.js'
const sourceAddress = 'TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC'
const to = 'TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE'
const chainGid = 'tron:728126428'
function node() {
 const state = { balance: '1000000000', slots: '1', matured: '1000000', receiverInactive: false, energy: '10000', estimate: '101', unsupported: false, staked: '10000000', delegable: '10000000', delegationExpiry: '1699999999000' }
 const methods: string[] = []
 const block = { height: '4660', timestamp: '1700000000000', refBlockBytes: '1234', refBlockHash: '0123456789abcdef' }
 const deps: TronPreparationDeps = { network: { family: 'tron', chainGid, nativeAssetGid: `${chainGid}/slip44:195`, tronPolicy: { actions: ['transfer', 'account_create', 'stake', 'unstake', 'withdraw_unstaked', 'delegate_resource', 'undelegate_resource', 'trc20_transfer', 'contract_call'], bandwidth: { formula: 'signed-protobuf-plus-result-reserve', signatureCount: 1, resultReserveBytes: 64 }, energy: { marginBps: 1000 } } }, sourceId: 'rpc', now: () => 1700000000000, rpc: {
  chainId: async () => chainGid, block: async () => ({ ...block }), blockAt: async () => ({ ...block }),
  fees: async () => { throw new Error('Native algorithm not selected') }, account: async () => { throw new Error('Native algorithm not selected') }, resources: async () => { throw new Error('Native algorithm not selected') },
  read: async (method, body) => {
   methods.push(method)
   switch (method) {
    case 'getaccount': return body.address === to && state.receiverInactive ? {} : { address: body.address, balance: body.address === sourceAddress ? state.balance : '0', frozenV2: [{ type: 'ENERGY', amount: state.staked }] }
    case 'getaccountresource': return { EnergyLimit: state.energy, EnergyUsed: '0', NetLimit: '10000', NetUsed: '0', freeNetLimit: '10000', freeNetUsed: '0' }
    case 'getchainparameters': return { chainParameter: [['getTransactionFee', '1000'], ['getCreateAccountFee', '100000'], ['getCreateNewAccountFeeInSystemContract', '1000000'], ['getCreateNewAccountBandwidthRate', '1'], ['getEnergyFee', '420'], ['getMaxFeeLimit', '1000000000'], ['getUnfreezeDelayDays', '14']].map(([key, value]) => ({ key, value })) }
    case 'getavailableunfreezecount': return { count: state.slots }
    case 'getcanwithdrawunfreezeamount': return { amount: state.matured }
    case 'getcandelegatedmaxsize': return { max_size: state.delegable }
    case 'getdelegatedresourceaccountindexv2': return { account: sourceAddress, toAccounts: [to] }
    case 'getdelegatedresourcev2': return { delegatedResource: [{ from: sourceAddress, to, frozen_balance_for_energy: '10000000', expire_time_for_energy: state.delegationExpiry }] }
    case 'estimateenergy': return state.unsupported ? { result: { result: false, code: 'CONTRACT_VALIDATE_ERROR', message: Array.from(new TextEncoder().encode('this node does not support estimate energy'), byte => byte.toString(16).padStart(2, '0')).join('') } } : { result: { result: true }, energy_required: state.estimate }
    default: throw new Error(`Unexpected technical read ${method}`)
   }
  },
 } }
 return { deps, state, methods }
}
it.each<TronDraftAction>([
 { kind: 'stake', resource: 'energy', amount: '1000000' },
 { kind: 'unstake', resource: 'energy', amount: '1000000' },
 { kind: 'withdraw_unstaked' },
 { kind: 'delegate_resource', resource: 'energy', to, amount: '1000000' },
 { kind: 'undelegate_resource', resource: 'energy', to, amount: '1000000' },
])('prepares and preserves transparent resource action $kind through all three checks', async action => {
 const { deps } = node()
 const prepared = await prepareTron({ chainGid, sourceAddress, action }, deps)
 expect(prepared.parameters.action).toEqual(action)
 const before = structuredClone(prepared.parameters)
 await expect(checkTronPrepared(prepared, deps)).resolves.toBeUndefined()
 await expect(checkTronSendable(prepared, deps)).resolves.toBeUndefined()
 await expect(inspectTronParameters({ chainGid, sourceAddress, parameters: prepared.parameters }, deps)).resolves.toMatchObject({ kind: 'action' })
 expect(prepared.parameters).toEqual(before)
})
it('prepares account activation only for an inactive distinct recipient', async () => {
 const { deps, state } = node()
 state.receiverInactive = true
 await expect(prepareTron({ chainGid, sourceAddress, action: { kind: 'account_create', to } }, deps)).resolves.toMatchObject({ parameters: { action: { kind: 'account_create', to } } })
 state.receiverInactive = false
 await expect(prepareTron({ chainGid, sourceAddress, action: { kind: 'account_create', to } }, deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
})
it.each(['slots', 'matured', 'delegable'] as const)('rejects unavailable %s prerequisites rather than changing an action', async field => {
 const { deps, state } = node()
 state[field] = '0'
 const action: TronDraftAction = field === 'slots' ? { kind: 'unstake', resource: 'energy', amount: '1000000' } : field === 'matured' ? { kind: 'withdraw_unstaked' } : { kind: 'delegate_resource', resource: 'energy', to, amount: '1000000' }
 await expect(prepareTron({ chainGid, sourceAddress, action }, deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
})
it('preserves generic call value/data and explicit fee limit without token ABI reads', async () => {
 const { deps, methods } = node()
 const action = { kind: 'contract_call' as const, to, value: '7', data: '0xa9059cbbabcd', fee_limit: '100000' }
 const prepared = await prepareTron({ chainGid, sourceAddress, action }, deps)
 expect(prepared.parameters.action).toEqual(action)
 expect(methods).not.toContain('triggerconstantcontract')
 expect(prepared.observations).toMatchObject({ action: { kind: 'contract_call', estimatedEnergy: '101', estimateSource: 'estimateenergy' } })
})
it('derives a missing generic fee limit with exact upward rounding, but never replaces an explicit insufficient one', async () => {
 const { deps } = node(), action = { kind: 'contract_call' as const, to, value: '0', data: '0x' }
 expect((await prepareTron({ chainGid, sourceAddress, action }, deps)).parameters.action).toMatchObject({ fee_limit: '47040' })
 await expect(prepareTron({ chainGid, sourceAddress, action: { ...action, fee_limit: '1' } }, deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
})
it('requires an explicit cap when energy estimation is explicitly unsupported, without fake energy evidence', async () => {
 const { deps, state } = node(), action = { kind: 'contract_call' as const, to, value: '0', data: '0x' }
 state.unsupported = true
 await expect(prepareTron({ chainGid, sourceAddress, action }, deps)).rejects.toMatchObject({ code: 'source-unavailable' })
 const prepared = await prepareTron({ chainGid, sourceAddress, action: { ...action, fee_limit: '100000' } }, deps)
 expect(prepared.parameters.action).toMatchObject({ fee_limit: '100000' })
 expect(prepared.observations).toMatchObject({ action: { kind: 'contract_call', estimateSource: 'explicit-limit' } })
 expect(prepared.fee).not.toHaveProperty('energyEstimate')
 expect(prepared.fee.reserveBase).toBe('100000')
})
it('rejects a saved delegation whose actual row has not expired', async () => {
 const { deps, state } = node()
 state.delegationExpiry = '1700000001000'
 await expect(prepareTron({ chainGid, sourceAddress, action: { kind: 'undelegate_resource', resource: 'energy', to, amount: '1000000' } }, deps)).rejects.toMatchObject({ code: 'prerequisite-failed' })
})
