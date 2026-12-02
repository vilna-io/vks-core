import { webcrypto } from 'node:crypto'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { tronObservations } from './observations.js'
import { tronActions } from './actions.js'
import type { TronPreparationDeps } from './types.js'
import { createTronRpc, validateTronRpcBase } from './rpc.js'
import { prepareTron, readTronResourceSnapshot as readPublicTronResourceSnapshot } from './index.js'
import { ActionPreparationError } from '../../contracts/preparation.js'
const network = () => ({ family: 'tron' as const, chainGid: 'tron:728126428', nativeAssetGid: 'tron:728126428/slip44:195', tronPolicy: { actions: ['transfer', 'account_create', 'stake', 'unstake', 'withdraw_unstaked', 'delegate_resource', 'undelegate_resource', 'trc20_transfer', 'contract_call'] as const, bandwidth: { formula: 'signed-protobuf-plus-result-reserve' as const, signatureCount: 1 as const, resultReserveBytes: 64 }, energy: { marginBps: 1000 } } })
const deps: TronPreparationDeps = { network: network(), sourceId: 'observation-rpc', now: () => Date.now(), rpc: createTronRpc('https://tron.example', async (url, init) => (await fetch(url, init)).text()) }
const { readTronResourceSnapshot } = tronObservations(deps)
const { prepareTronAction, checkSavedTronParameters } = tronActions(deps)
const address = 'TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC'
const input = { chainGid: 'tron:728126428', sourceAddress: address }
function node(options: { decimals?: string; transferReturn?: string; estimateFailure?: string; transferFailure?: boolean } = {}) {
  const state: { inactive: boolean; balance: string; energy: string | null; energyFee: string | null; stake: string; free: string; estimate: string; omitEnergy: boolean; referenceHash: string; headHeight: number; frozenV2: unknown[]; unfrozenV2?: unknown[] } = { inactive: false, balance: '0', energy: '10000', energyFee: '420', stake: '10000', free: '0', estimate: '101', omitEnergy: false, referenceHash: '0102030405060708', headHeight: 4660, frozenV2: [{ type: 'ENERGY', amount: '9007199254740993' }, { type: 'ENERGY', amount: '7' }] }
  const response = (body: unknown) => Promise.resolve(Response.json(body))
  vi.stubGlobal('fetch', vi.fn((url: string, init?: RequestInit) => {
    const method = url.slice(url.lastIndexOf('/') + 1)
    const body = JSON.parse(init?.body as string) as Record<string, unknown>
    switch (method) {
      case 'getblockbynum':
        if (body.num === 0) return response({ blockID: '0'.repeat(56) + '2b6653dc' })
        return response({ blockID: '0000000000001234' + state.referenceHash + '0'.repeat(32), block_header: { raw_data: { number: 4660, timestamp: 1700000000000 } } })
      case 'getnowblock': return response({ blockID: '00000000000012340102030405060708' + '0'.repeat(32), block_header: { raw_data: { number: state.headHeight, timestamp: 1700000000000 } } })
      case 'getaccount': return response(state.inactive ? {} : { address, balance: state.balance, frozenV2: state.frozenV2, unfrozenV2: state.unfrozenV2, account_resource: { acquired_delegated_frozenV2_balance_for_energy: '123' } })
      case 'getaccountresource': return response({ ...(state.omitEnergy ? {} : { EnergyLimit: state.energy, EnergyUsed: '0' }), NetLimit: state.stake, NetUsed: '0', freeNetLimit: state.free, freeNetUsed: '0' })
      case 'getchainparameters': return response({ chainParameter: [
        ['getTransactionFee', '1000'], ['getCreateAccountFee', '100000'], ['getCreateNewAccountFeeInSystemContract', '1000000'],
        ['getCreateNewAccountBandwidthRate', '1'], ['getEnergyFee', state.energyFee], ['getMaxFeeLimit', '1000000000'], ['getUnfreezeDelayDays', '14'],
      ].map(([key, value]) => ({ key, value })) })
      case 'getdelegatedresourceaccountindexv2': return response({ account: address })
      case 'triggerconstantcontract':
        if (options.transferFailure && body.function_selector === 'transfer(address,uint256)') return response({ result: { result: true }, transaction: { ret: [{ ret: 'FAILED' }] }, constant_result: [''] })
        return response({ result: { result: true }, energy_used: state.estimate, constant_result: [body.function_selector === 'decimals()' ? (options.decimals ?? '6').padStart(64, '0') : body.function_selector === 'balanceOf(address)' ? 'ff'.padStart(64, '0') : options.transferReturn ?? '1'.padStart(64, '0')] })
      case 'getcanwithdrawunfreezeamount': return response({})
      case 'getavailableunfreezecount': return response({ count: '1' })
      case 'estimateenergy': return response(options.estimateFailure ? { result: { result: false, code: 'CONTRACT_VALIDATE_ERROR', message: Buffer.from(options.estimateFailure).toString('hex') } } : { result: { result: true }, energy_required: state.estimate })
      default: throw new Error(`Unexpected RPC ${method}`)
    }
  }))
  return state
}
const tokenInput = { ...input, tokenDecimals: 6, action: { kind: 'trc20_transfer' as const, token: 'TDt1LWeDbs6ymSN5Bo4mW72wrnwAU64Cme', to: 'TYNYPqVYqj7Fv8CqV3AJZ4mmhNuAx7CxHe', amount: '1' } }
beforeEach(() => { vi.stubGlobal('crypto', webcrypto); vi.useFakeTimers(); vi.setSystemTime(1700000000000) })
afterEach(() => { vi.unstubAllGlobals(); vi.useRealTimers() })
it('keeps principal exact and distinct from resource quota; missing quota remains unavailable', async () => {
  const state = node()
  state.energy = '9007199254740993'
  const snapshot = await readTronResourceSnapshot(input)
  expect(snapshot.owner?.stake.energy).toBe('9007199254741000')
  expect(snapshot.owner?.incoming.energy).toBe('123')
  expect(snapshot.energy).toEqual({ state: 'observed', value: { limit: '9007199254740993', used: '0', available: '9007199254740993' } })
  expect(snapshot.totals.state).toBe('unavailable')
  expect(snapshot.writeReadiness).toBe('not-evaluated')
  state.omitEnergy = true
  expect((await readTronResourceSnapshot(input)).energy).toEqual({ state: 'unavailable', fact: 'EnergyLimit' })
})
it.each([false, true])('owns the acquired block independently of the adapter cache (mutates during reads: %s)', async mutateDuringReads => {
  node()
  const cachedBlock = { height: '4660', timestamp: '1700000000000', refBlockBytes: '1234', refBlockHash: '0102030405060708' }
  const snapshotDeps: TronPreparationDeps = {
    ...deps,
    rpc: {
      ...deps.rpc,
      block: async () => cachedBlock,
      read: async (path, body, signal) => {
        if (mutateDuringReads && path === 'getaccount') {
          cachedBlock.height = '4661'
          cachedBlock.timestamp = '1700000003000'
        }
        return deps.rpc.read(path, body, signal)
      },
    },
  }
  const snapshot = await readPublicTronResourceSnapshot(input, snapshotDeps)
  expect(snapshot.block).toEqual({ height: '4660', timestamp: '1700000000000', refBlockBytes: '1234', refBlockHash: '0102030405060708' })
  expect(() => {
    cachedBlock.height = '4662'
    cachedBlock.timestamp = '1700000006000'
  }).not.toThrow()
  expect(cachedBlock).toMatchObject({ height: '4662', timestamp: '1700000006000' })
  expect(Reflect.set(snapshot.block, 'height', '9999')).toBe(false)
  expect(Reflect.set(snapshot.block, 'timestamp', '1700000009000')).toBe(false)
  expect(snapshot.block).toEqual({ height: '4660', timestamp: '1700000000000', refBlockBytes: '1234', refBlockHash: '0102030405060708' })
})
it('prepares a zero-TRX token transfer with sufficient resources and rounds Energy margin up', async () => {
  node()
  const prepared = await prepareTronAction(tokenInput)
  // ceil(101 * 1.1) = 112; signed fee_limit = 112 * 420 sun.
  expect(prepared.fee).toMatchObject({ energyEstimate: '101', energyBudget: '112', signedFeeLimitSun: '47040', estimatedFeeBase: '0', reserveBase: '0' })
  expect(prepared.parameters.action).toMatchObject({ fee_limit: '47040' })
})
it('reports known insufficient token funds instead of a failing transfer simulation as unavailable RPC', async () => {
  node({ transferFailure: true })
  await expect(prepareTron({ ...tokenInput, action: { ...tokenInput.action, amount: '256' } }, deps)).rejects.toMatchObject({
    code: 'prerequisite-failed',
    details: { reason: 'insufficient-funds', required: '256', available: '255' },
  })
})
it('does not add stake and free bandwidth buckets together', async () => {
  const state = node()
  state.stake = '200'; state.free = '200'
  await expect(prepareTronAction(tokenInput)).rejects.toMatchObject({ reason: 'balance' })
})
it('rejects insufficient resources and TRX and never raises a saved signed fee_limit', async () => {
  const state = node()
  state.energy = '111'
  await expect(prepareTronAction(tokenInput)).rejects.toMatchObject({ reason: 'balance' })
  state.energy = '10000'
  const prepared = await prepareTronAction(tokenInput)
  const signed = structuredClone(prepared.parameters)
  state.estimate = '102'
  await expect(checkSavedTronParameters({ ...input, parameters: signed })).rejects.toMatchObject({ reason: 'fee-limit' })
  expect(signed.action).toMatchObject({ fee_limit: '47040' })
})

it('uses liquid TRX for missing Energy and Bandwidth and rejects an unaffordable reserve', async () => {
  const state = node()
  state.energy = '12'; state.stake = '0'; state.free = '0'; state.balance = '1000000'
  const prepared = await prepareTronAction(tokenInput)
  const expectedReserve = BigInt(prepared.fee.bandwidth) * 1000n + 100n * 420n
  expect(prepared.fee.reserveBase).toBe(expectedReserve.toString())
  expect(prepared.parameters.action).toMatchObject({ fee_limit: '47040' })
  state.balance = (expectedReserve - 1n).toString()
  await expect(prepareTronAction(tokenInput)).rejects.toMatchObject({ reason: 'balance' })
})

it('checks catalogue decimals against the token contract before preparing', async () => {
  node({ decimals: '12' })
  await expect(prepareTronAction(tokenInput)).rejects.toThrow()
})
it.each(['', '1'.padStart(64, '0')])('accepts successful token transfer ABI return %j through public preparation', async transferReturn => {
  node({ transferReturn })
  await expect(prepareTron(tokenInput, deps)).resolves.toMatchObject({ parameters: { action: { token: tokenInput.action.token } } })
})
it('classifies a successful token simulation returning ABI false as reverted, not unavailable', async () => {
  // balanceOf returns 255, exceeding the requested one token base unit.
  node({ transferReturn: '0'.repeat(64) })
  const preparation = prepareTron(tokenInput, deps)
  await expect(preparation).rejects.toBeInstanceOf(ActionPreparationError)
  await expect(preparation).rejects.toMatchObject({
    code: 'prerequisite-failed',
    details: { reason: 'reverted' },
  })
})
it.each(['0', 'gg'.repeat(32), '2'.padStart(64, '0')])('keeps malformed or nonboolean token ABI return %j unavailable', async transferReturn => {
  node({ transferReturn })
  const preparation = prepareTron(tokenInput, deps)
  await expect(preparation).rejects.toBeInstanceOf(ActionPreparationError)
  await expect(preparation).rejects.toMatchObject({
    code: 'source-unavailable',
    details: { reason: 'invalid-response' },
  })
})
it('uses successful simulation only when the node explicitly does not support estimateenergy', async () => {
  node({ estimateFailure: 'this node does not support estimate energy' })
  await expect(prepareTronAction(tokenInput)).resolves.toMatchObject({ observations: { action: { estimateSource: 'simulation', estimatedEnergy: '101' } } })
  node({ estimateFailure: 'execution reverted' })
  await expect(prepareTronAction(tokenInput)).rejects.toThrow()
})

it.each(['quota', 'fee'] as const)('rejects explicit null %s instead of defaulting to zero', async field => {
  const state = node()
  if (field === 'quota') state.energy = null
  else state.energyFee = null
  await expect(prepareTronAction(tokenInput)).rejects.toThrow()
})
it('allows a first unstake with a qualified empty zero-maturity response', async () => {
  node()
  const prepared = await prepareTronAction({ ...input, action: { kind: 'unstake', resource: 'energy', amount: '1000000' } })
  expect(prepared.observations.action).toMatchObject({ kind: 'unstake', maturedSun: '0', availableSlots: '1' })
  expect(prepared.parameters.action).toEqual({ kind: 'unstake', resource: 'energy', amount: '1000000' })
})
it('rejects a changed canonical reference hash after the head advances', async () => {
  const state = node()
  const prepared = await prepareTronAction(tokenInput)
  state.headHeight = 4661
  state.referenceHash = 'aabbccddeeff0011'
  await expect(checkSavedTronParameters({ ...input, parameters: prepared.parameters })).rejects.toMatchObject({ reason: 'reference' })
})
it.each(['?key=example', '#fragment', '?', '#'])('rejects an unsafe RPC base suffix %s at adapter configuration', suffix => {
  expect(() => validateTronRpcBase(`https://tron.example/${suffix}`)).toThrow()
})

it.each([undefined, '0', 0])('accepts java-tron zero TRON_POWER placeholders with amount %s', async amount => {
  const state = node()
  // Wallet.getAccount pads frozenV2 for every ResourceCode, even without stake.
  state.frozenV2 = [{}, { type: 'ENERGY' }, { type: 'TRON_POWER', ...(amount === undefined ? {} : { amount }) }]
  const snapshot = await readTronResourceSnapshot(input)
  expect(snapshot.owner?.stake).toEqual({ bandwidth: '0', energy: '0' })
  expect(snapshot.writeReadiness).toBe('not-evaluated')
})
it('keeps supported stake exact beside a numeric zero TRON_POWER placeholder', async () => {
  const state = node()
  state.frozenV2.push({ type: 2, amount: 0 })
  expect((await readTronResourceSnapshot(input)).owner?.stake).toEqual({ bandwidth: '0', energy: '9007199254741000' })
})
it.each([
  { type: 'TRON_POWER', amount: '1' },
  { type: '2', amount: '1' },
  { type: 'TRON_POWER', amount: null },
  { type: 'TRON_POWER', amount: '-1' },
  { type: 'TRON_POWER', amount: '00' },
  { type: 'UNKNOWN', amount: '0' },
  { type: '3', amount: '0' },
])('rejects unsupported or malformed frozen principal %j', async entry => {
  const state = node()
  state.frozenV2.push(entry)
  await expect(readTronResourceSnapshot(input)).rejects.toThrow()
  await expect(prepareTronAction(tokenInput)).rejects.toThrow()
})
it('rejects TRON_POWER in pending unfreezes even when its amount is zero', async () => {
  const state = node()
  state.unfrozenV2 = [{ type: 'TRON_POWER', unfreeze_amount: '0' }]
  await expect(readTronResourceSnapshot(input)).rejects.toThrow()
})

it('observes an inactive on-chain account without reading quotas or authorizing an action', async () => {
  const state = node()
  state.inactive = true
  const snapshot = await readTronResourceSnapshot(input)
  expect(snapshot.owner).toBeUndefined()
  expect(snapshot.energy).toEqual({ state: 'unavailable', fact: 'inactive owner' })
  expect(snapshot.writeReadiness).toBe('not-evaluated')
  expect(fetch).not.toHaveBeenCalledWith('https://tron.example/wallet/getaccountresource', expect.anything())
  await expect(prepareTronAction({ ...input, action: { kind: 'stake', resource: 'energy', amount: '1000000' } })).rejects.toThrow()
})
