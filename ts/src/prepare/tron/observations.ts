import type { TronActionObservations, TronAccountObservation, TronResourceQuota, TronActionEvidence, TronResource } from '../../contracts/preparation.js'
import { base58Payload } from '../../internal/base58.js'
import { rpcInteger, rpcRecord } from '../../internal/rpc-json.js'
import { ActionPreparationError } from '../../contracts/preparation.js'
import type { TronAction } from './protocol.js'
import { resolvedTronNetwork, type TronPreparationDeps, type TronPreparationInput } from './types.js'
export type { TronPreparationInput } from './types.js'
export type { TronActionObservations } from '../../contracts/preparation.js'
export interface TronReadOptions {
  signal?: AbortSignal
  isCurrent?: () => boolean
}
export function tronAdmission(options: TronReadOptions) {
  options.signal?.throwIfAborted()
  if (options.isCurrent && !options.isCurrent()) throw new DOMException('Preparation superseded', 'AbortError')
}
export class TronObservationUnavailable extends Error {
  constructor(readonly fact: string) {
    super(`Tron observation unavailable: ${fact}`)
    this.name = 'TronObservationUnavailable'
  }
}
export function freezeTron<T>(value: T): Readonly<T> {
  if (value && typeof value === 'object') {
    for (const child of Object.values(value)) freezeTron(child)
    Object.freeze(value)
  }
  return value
}
const maxInt64 = (1n << 63n) - 1n
const uint256 = (1n << 256n) - 1n
const n = (row: Record<string, unknown>, key: string) => rpcInteger(row[key] === undefined ? '0' : row[key], key)
const list = (value: unknown): unknown[] => {
  if (value === undefined) return []
  if (!Array.isArray(value)) throw new TronObservationUnavailable('repeated field')
  return value
}
function resource(value: unknown): TronResource {
  if (value === undefined || value === 'BANDWIDTH' || value === '0') return 'bandwidth'
  if (value === 'ENERGY' || value === '1') return 'energy'
  throw new TronObservationUnavailable('resource type')
}
function supportedBandwidthPolicy(policy: { formula: string; signatureCount: number }) {
  return policy.formula === 'signed-protobuf-plus-result-reserve' && policy.signatureCount === 1
}

export function tronObservations(deps: TronPreparationDeps) {
const vksNetworkConfig = (chainGid: string) => resolvedTronNetwork(deps, chainGid)
function tronOperationNetwork(chainGid: string, kind: TronAction['kind']) {
  const network = vksNetworkConfig(chainGid)
  const p = network?.tronPolicy
  if (network?.family !== 'tron' || !p) throw new TronObservationUnavailable('operation support')
  
  if (!p.actions.includes(kind) || !supportedBandwidthPolicy(p.bandwidth) ||
    !Number.isSafeInteger(p.bandwidth.resultReserveBytes) || p.bandwidth.resultReserveBytes !== 64 ||
    !Number.isSafeInteger(p.energy.marginBps) || p.energy.marginBps < 0)
    throw new TronObservationUnavailable('operation policy')
  return { network, policy: freezeTron(structuredClone(p)) }
}
async function observationContext(chainGid: string, sourceAddress: string, options: TronReadOptions) {
  const network = vksNetworkConfig(chainGid)
  if (network?.family !== 'tron') throw new TronObservationUnavailable('network')
  
  const rpc = deps.rpc
  async function checked<T>(operation: Promise<T>): Promise<T> {
    try {
      const value = await operation
      tronAdmission(options)
      return value
    } catch (error) {
      tronAdmission(options)
      throw error
    }
  }
  const addr = async (value: string) => {
    if (!/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(value)) throw new TronObservationUnavailable('address')
    return checked(base58Payload(value, 0x41))
  }
  const post = async (method: string, body: Record<string, unknown>) => {
    const row = await checked(rpc.read(method, body, options.signal))
    const scalarFields: Record<string, string> = {
      getcanwithdrawunfreezeamount: 'amount',
      getavailableunfreezecount: 'count',
      getcandelegatedmaxsize: 'max_size',
    }
    const scalar = scalarFields[method]
    if (scalar && Object.keys(row).some(key => key !== scalar)) {
      throw new TronObservationUnavailable(method)
    }
    if (method === 'getaccountresource' && Object.keys(row).length > 0 &&
      !['EnergyLimit', 'EnergyUsed', 'NetLimit', 'NetUsed', 'freeNetLimit', 'freeNetUsed', 'TotalEnergyLimit', 'TotalEnergyWeight', 'TotalNetLimit', 'TotalNetWeight'].some(key => row[key] !== undefined)) {
      throw new TronObservationUnavailable(method)
    }
    return row
  }
  const address = sourceAddress
  await addr(address)
  if (await checked(rpc.chainId(options.signal)) !== chainGid) throw new TronObservationUnavailable('network identity')
  const block = { ...await checked(rpc.block(options.signal)) }
  async function account(value: string): Promise<TronAccountObservation | undefined> {
    await addr(value)
    const row = await post('getaccount', { address: value, visible: true })
    if (!Object.keys(row).length) return undefined
    if (row.address !== value || (row.type !== undefined && row.type !== 'Normal' && row.type !== '0'))
      throw new TronObservationUnavailable('normal account identity')
    const stake = { bandwidth: 0n, energy: 0n }
    for (const value of list(row.frozenV2)) {
      const entry = rpcRecord(value)
      const amount = n(entry, 'amount')
      // java-tron Wallet.sortFrozenV2List pads every ResourceCode with zero.
      // Only its empty TRON_POWER placeholder is outside our resource model.
      if ((entry.type === 'TRON_POWER' || entry.type === '2') && amount === '0') continue
      const kind = resource(entry.type)
      stake[kind] += BigInt(amount)
      if (stake[kind] > maxInt64) throw new TronObservationUnavailable('stake overflow')
    }
    const energy = row.account_resource === undefined ? {} : rpcRecord(row.account_resource)
    return freezeTron({ active: true as const, type: 'normal' as const, balanceSun: n(row, 'balance'),
      stake1: { bandwidth: list(row.frozen).reduce<bigint>((sum, value) => sum + BigInt(n(rpcRecord(value), 'frozen_balance')), 0n).toString(), energy: energy.frozen_balance_for_energy === undefined ? '0' : n(rpcRecord(energy.frozen_balance_for_energy), 'frozen_balance') },
      stake: { bandwidth: String(stake.bandwidth), energy: String(stake.energy) },
      outgoing: { bandwidth: n(row, 'delegated_frozenV2_balance_for_bandwidth'), energy: n(energy, 'delegated_frozenV2_balance_for_energy') },
      incoming: { bandwidth: n(row, 'acquired_delegated_frozenV2_balance_for_bandwidth'), energy: n(energy, 'acquired_delegated_frozenV2_balance_for_energy') },
      pending: list(row.unfrozenV2).map(value => { const entry = rpcRecord(value); return { resource: resource(entry.type), amountSun: n(entry, 'unfreeze_amount'), expiresMs: rpcInteger(entry.unfreeze_expire_time === undefined ? '0' : entry.unfreeze_expire_time, 'unfreeze expiry', BigInt(Number.MAX_SAFE_INTEGER)) } }),
    })
  }
  return { rpc, post, checked, addr, address, block, account }
}
async function readTronFees(post: (method: string, body: Record<string, unknown>) => Promise<Record<string, unknown>>): Promise<TronActionObservations['fees']> {
  const feeResponse = await post('getchainparameters', {})
  if (!Array.isArray(feeResponse.chainParameter)) throw new TronObservationUnavailable('chain parameters')
  const keys = { transactionFee: 'getTransactionFee', createAccountFee: 'getCreateAccountFee', createSystemFee: 'getCreateNewAccountFeeInSystemContract', createBandwidthRate: 'getCreateNewAccountBandwidthRate', energyFee: 'getEnergyFee', maxFeeLimit: 'getMaxFeeLimit', unfreezeDelayDays: 'getUnfreezeDelayDays' } as const
  const selected = new Map<string, string>()
  for (const value of feeResponse.chainParameter) {
    const row = rpcRecord(value)
    if (typeof row.key !== 'string') throw new TronObservationUnavailable('parameter key')
    if (!(Object.values(keys) as string[]).includes(row.key)) continue
    if (selected.has(row.key)) throw new TronObservationUnavailable('duplicate parameter')
    selected.set(row.key, n(row, 'value'))
  }
  const get = (key: string) => {
    const value = selected.get(key)
    if (value === undefined) throw new TronObservationUnavailable(key)
    return value
  }
  return { transactionFee: get(keys.transactionFee), createAccountFee: get(keys.createAccountFee), createSystemFee: get(keys.createSystemFee), createBandwidthRate: get(keys.createBandwidthRate), energyFee: get(keys.energyFee), maxFeeLimit: get(keys.maxFeeLimit), unfreezeDelayDays: get(keys.unfreezeDelayDays) }
}

/** No selected action, token, receiver or operation support is needed. */
async function readTronResourceSnapshot(
  original: Readonly<{ chainGid: string; sourceAddress: string }>,
  options: TronReadOptions = {},
): Promise<Readonly<TronResourceSnapshot>> {
  tronAdmission(options)
  const input = structuredClone(original)
  const context = await observationContext(input.chainGid, input.sourceAddress, options)
  tronAdmission(options)
  const owner = await context.account(input.sourceAddress)
  if (!owner) {
    const unavailable = { state: 'unavailable', fact: 'inactive owner' } as const
    return freezeTron({ chainGid: input.chainGid, sourceAddress: input.sourceAddress,
      observedAt: deps.now(), block: context.block, owner: undefined,
      energy: unavailable, stakeBandwidth: unavailable, freeBandwidth: unavailable,
      totals: unavailable, globalFreeAvailability: 'unavailable' as const,
      peers: unavailable, fees: unavailable, writeReadiness: 'not-evaluated' as const })
  }
  async function fact<T>(read: () => Promise<T>): Promise<TronReadFact<T>> {
    try {
      const value = await read()
      tronAdmission(options)
      return { state: 'observed', value }
    } catch (error) {
      tronAdmission(options)
      if (deps.isAccessError?.(error) || !(error instanceof TronObservationUnavailable)) throw error
      return { state: 'unavailable', fact: error.fact }
    }
  }
  const resourceResponse = await fact(() => context.post('getaccountresource', {
    address: input.sourceAddress,
    visible: true,
  }))
  function quotaFact(limit: string, used: string): TronReadFact<TronResourceQuota> {
    if (resourceResponse.state === 'unavailable') return resourceResponse
    const row = resourceResponse.value
    if (row[limit] === undefined && row[used] === undefined) {
      return { state: 'unavailable', fact: limit }
    }
    const l = n(row, limit)
    const u = n(row, used)
    return {
      state: 'observed',
      value: {
        limit: l,
        used: u,
        available: String(BigInt(l) > BigInt(u) ? BigInt(l) - BigInt(u) : 0n),
      },
    }
  }
  const energy = quotaFact('EnergyLimit', 'EnergyUsed')
  const stakeBandwidth = quotaFact('NetLimit', 'NetUsed')
  const freeBandwidth = quotaFact('freeNetLimit', 'freeNetUsed')
  let totals: TronReadFact<TronActionObservations['totals']>
  if (resourceResponse.state === 'unavailable') {
    totals = resourceResponse
  } else {
    const row = resourceResponse.value
    const keys = ['TotalEnergyLimit', 'TotalEnergyWeight', 'TotalNetLimit', 'TotalNetWeight']
    // Parse all present fields first: malformed values remain errors even when
    // a separate omitted total makes the complete totals fact unavailable.
    for (const key of keys) {
      if (row[key] !== undefined) n(row, key)
    }
    const missing = keys.find(key => row[key] === undefined)
    totals = missing
      ? { state: 'unavailable', fact: missing }
      : {
        state: 'observed',
        value: {
          energyLimit: n(row, 'TotalEnergyLimit'),
          energyWeight: n(row, 'TotalEnergyWeight'),
          bandwidthLimit: n(row, 'TotalNetLimit'),
          bandwidthWeight: n(row, 'TotalNetWeight'),
        },
      }
  }
  const fees = await fact(() => readTronFees(context.post))
  const peers = await fact(async () => {
    const row = await context.post('getdelegatedresourceaccountindexv2', { value: input.sourceAddress, visible: true })
    if (row.account !== input.sourceAddress) throw new TronObservationUnavailable('delegation index identity')
    const from: string[] = []
    const to: string[] = []
    for (const [values, output] of [[list(row.fromAccounts), from], [list(row.toAccounts), to]] as const) {
      for (const value of values) {
        if (typeof value !== 'string') throw new TronObservationUnavailable('peer address')
        await context.addr(value)
        output.push(value)
      }
    }
    return { from, to }
  })
  tronAdmission(options)
  return freezeTron({ chainGid: input.chainGid, sourceAddress: input.sourceAddress, observedAt: deps.now(), block: context.block, owner, energy, stakeBandwidth, freeBandwidth, totals, globalFreeAvailability: 'unavailable' as const, peers, fees, writeReadiness: 'not-evaluated' as const })
}

/** Qualified successful method context is mandatory before protobuf zero defaults. */
async function readTronActionObservations(original: TronPreparationInput, options: TronReadOptions = {}): Promise<Readonly<TronActionObservations>> {
  tronAdmission(options)
  const input = structuredClone(original)
  const { policy } = tronOperationNetwork(input.chainGid, input.action.kind)
  const { post, addr, address, block, account } = await observationContext(input.chainGid, input.sourceAddress, options)
  const owner = await account(address)
  if (!owner) throw new TronObservationUnavailable('active owner')
  const quotas = await post('getaccountresource', { address, visible: true })
  const quota = (limit: string, used: string): TronResourceQuota => {
    const l = n(quotas, limit)
    const u = n(quotas, used)
    return { limit: l, used: u, available: String(BigInt(l) > BigInt(u) ? BigInt(l) - BigInt(u) : 0n) }
  }
  const fees = await readTronFees(post)
  const a = input.action
  let evidence: TronActionEvidence
  const matured = async () => n(await post('getcanwithdrawunfreezeamount', { owner_address: address, timestamp: Number(block.timestamp), visible: true }), 'amount')
  switch (a.kind) {
    case 'transfer': case 'account_create': evidence = { kind: a.kind, receiverActive: !!await account(a.to) }; break
    case 'stake': evidence = { kind: a.kind }; break
    case 'unstake': evidence = { kind: a.kind, availableSlots: n(await post('getavailableunfreezecount', { owner_address: address, visible: true }), 'count'), maturedSun: await matured(), unfreezeDelayMs: (BigInt(fees.unfreezeDelayDays) * 86400000n).toString(), mayReduceVotes: true }; break
    case 'withdraw_unstaked': evidence = { kind: a.kind, maturedSun: await matured() }; break
    case 'delegate_resource': {
      if (!await account(a.to)) throw new TronObservationUnavailable('active normal receiver')
      evidence = { kind: a.kind, receiverActive: true, receiverType: 'normal', delegableSun: n(await post('getcandelegatedmaxsize', { owner_address: address, type: a.resource === 'energy' ? 1 : 0, visible: true }), 'max_size') }; break
    }
    case 'undelegate_resource': {
      await addr(a.to)
      const index = await post('getdelegatedresourceaccountindexv2', { value: address, visible: true })
      if (index.account !== address) throw new TronObservationUnavailable('delegation index identity')
      const peers = { from: list(index.fromAccounts), to: list(index.toAccounts) }
      const from: string[] = [], to: string[] = []
      for (const [values, output] of [[peers.from, from], [peers.to, to]] as const) for (const value of values) { if (typeof value !== 'string') throw new TronObservationUnavailable('peer'); await addr(value); output.push(value) }
      const response = await post('getdelegatedresourcev2', { fromAddress: address, toAddress: a.to, visible: true })
      const rows = list(response.delegatedResource).map(value => {
        const row = rpcRecord(value)
        if (row.from !== address || row.to !== a.to) throw new TronObservationUnavailable('delegation row identity')
        return { from: address, to: a.to, bandwidthSun: n(row, 'frozen_balance_for_bandwidth'), energySun: n(row, 'frozen_balance_for_energy'), bandwidthExpiryMs: rpcInteger(row.expire_time_for_bandwidth === undefined ? '0' : row.expire_time_for_bandwidth, 'expiry', BigInt(Number.MAX_SAFE_INTEGER)), energyExpiryMs: rpcInteger(row.expire_time_for_energy === undefined ? '0' : row.expire_time_for_energy, 'expiry', BigInt(Number.MAX_SAFE_INTEGER)) }
      })
      const amount = rows.reduce((sum, row) => sum + (BigInt(a.resource === 'energy' ? row.energyExpiryMs : row.bandwidthExpiryMs) < BigInt(block.timestamp) ? BigInt(a.resource === 'energy' ? row.energySun : row.bandwidthSun) : 0n), 0n)
      evidence = { kind: a.kind, rows, availableSun: String(amount), peers: { from, to } }; break
    }
    case 'trc20_transfer': {
      await addr(a.token)
      const recipient = (await addr(a.to)).slice(2).padStart(64, '0')
      const amount = rpcInteger(a.amount, 'token amount', uint256)
      if (amount === '0') throw new TronObservationUnavailable('positive token amount')
      const args = { owner_address: address, contract_address: a.token, visible: true }
      function successful(row: Record<string, unknown>) {
        if (row.transaction !== undefined) {
          const transaction = rpcRecord(row.transaction)
          for (const value of list(transaction.ret)) {
            const ret = rpcRecord(value)
            if ((ret.ret !== undefined && ret.ret !== 'SUCESS') || (ret.contractRet !== undefined && ret.contractRet !== 'SUCCESS')) throw new TronObservationUnavailable('transaction execution')
          }
        }
        const result = rpcRecord(row.result)
        if (result.result !== true || (result.code !== undefined && result.code !== 'SUCCESS') || (result.message !== undefined && result.message !== '') || row.resMessage !== undefined || row.code !== undefined || (row.ret !== undefined && list(row.ret).some(value => rpcRecord(value).contractRet !== 'SUCCESS')))
          throw new TronObservationUnavailable('contract execution')
      }
      function returned(row: Record<string, unknown>) {
        const values = list(row.constant_result)
        if (values.length !== 1 || typeof values[0] !== 'string' || !/^(?:[0-9a-fA-F]{64})?$/.test(values[0])) throw new TronObservationUnavailable('ABI return')
        return values[0]
      }
      const decimalsResponse = await post('triggerconstantcontract', { ...args, function_selector: 'decimals()', parameter: '' })
      successful(decimalsResponse)
      const decimalsHex = returned(decimalsResponse)
      if (!decimalsHex) throw new TronObservationUnavailable('token decimals')
      const decimals = BigInt(`0x${decimalsHex}`)
      if (decimals > 64n || (input.tokenDecimals !== undefined && (!Number.isSafeInteger(input.tokenDecimals) || decimals !== BigInt(input.tokenDecimals))))
        throw new TronObservationUnavailable('token decimals changed')
      const balanceResponse = await post('triggerconstantcontract', { ...args, function_selector: 'balanceOf(address)', parameter: (await addr(address)).slice(2).padStart(64, '0') })
      successful(balanceResponse)
      const balanceHex = returned(balanceResponse)
      if (!balanceHex) throw new TronObservationUnavailable('token balance')
      const balance = BigInt(`0x${balanceHex}`)
      if (balance < BigInt(amount)) throw new ActionPreparationError('prerequisite-failed', { reason: 'insufficient-funds', required: amount, available: balance.toString() })
      const call = { ...args, function_selector: 'transfer(address,uint256)', parameter: recipient + BigInt(amount).toString(16).padStart(64, '0') }
      const simulation = await post('triggerconstantcontract', call)
      successful(simulation)
      const output = returned(simulation)
      if (output) {
        const result = BigInt(`0x${output}`)
        if (result === 0n) throw new ActionPreparationError('prerequisite-failed', { reason: 'reverted' })
        if (result !== 1n) throw new TronObservationUnavailable('transfer ABI boolean')
      }
      let estimatedEnergy: string, estimateSource: 'estimateenergy' | 'simulation' = 'estimateenergy'
      const estimate = await post('estimateenergy', call)
      // Only an explicit unsupported-method response admits simulation fallback.
      const status = rpcRecord(estimate.result)
      if (status.result !== true) {
        if (status.code !== 'CONTRACT_VALIDATE_ERROR' || status.message !== Array.from(new TextEncoder().encode('this node does not support estimate energy'), byte => byte.toString(16).padStart(2, '0')).join('')) throw new TronObservationUnavailable('energy estimate')
        estimatedEnergy = n(simulation, 'energy_used')
        estimateSource = 'simulation'
      } else {
        successful(estimate)
        estimatedEnergy = n(estimate, 'energy_required')
      }
      if (estimatedEnergy === '0') throw new TronObservationUnavailable('positive energy estimate')
      evidence = { kind: a.kind, balance: balance.toString(), estimatedEnergy, estimateSource, returnValue: output ? 'abi-true' : 'empty' }; break
    }
    case 'contract_call': {
      await addr(a.to)
      rpcInteger(a.value, 'call value', maxInt64)
      if (!/^0x(?:[0-9a-fA-F]{2})*$/.test(a.data)) throw new ActionPreparationError('invalid-input', { reason: 'invalid-value', path: ['action', 'data'] })
      let estimate: Record<string, unknown>
      try {
        estimate = await post('estimateenergy', { owner_address: address, contract_address: a.to, call_value: a.value, data: a.data.slice(2), visible: true })
      } catch (error) {
        tronAdmission(options)
        if (deps.isAccessError?.(error) || a.fee_limit === undefined || !(error instanceof ActionPreparationError) || error.code !== 'source-unavailable' || (error.details.reason !== 'network' && error.details.reason !== 'timeout' && error.details.reason !== 'rpc-error')) throw error
        evidence = { kind: a.kind, estimateSource: 'explicit-limit' }
        break
      }
      const status = rpcRecord(estimate.result)
      if (status.result === true) {
        const estimatedEnergy = n(estimate, 'energy_required')
        if (estimatedEnergy === '0') throw new TronObservationUnavailable('positive energy estimate')
        evidence = { kind: a.kind, estimatedEnergy, estimateSource: 'estimateenergy' }
      } else {
        const unsupported = status.code === 'CONTRACT_VALIDATE_ERROR' && status.message === Array.from(new TextEncoder().encode('this node does not support estimate energy'), byte => byte.toString(16).padStart(2, '0')).join('')
        if (!unsupported) throw new ActionPreparationError('prerequisite-failed', { reason: 'reverted' })
        if (a.fee_limit === undefined) throw new ActionPreparationError('source-unavailable', { reason: 'rpc-error' })
        evidence = { kind: a.kind, estimateSource: 'explicit-limit' }
      }
      break
    }
  }
  tronAdmission(options)
  return freezeTron({ sourceId: deps.sourceId, chainGid: input.chainGid, sourceAddress: address, observedAt: deps.now(), policy: policy, block, owner, energy: quota('EnergyLimit', 'EnergyUsed'), bandwidth: { stake: quota('NetLimit', 'NetUsed'), free: quota('freeNetLimit', 'freeNetUsed'), globalFreeAvailability: 'unavailable' as const }, totals: { energyLimit: n(quotas, 'TotalEnergyLimit'), energyWeight: n(quotas, 'TotalEnergyWeight'), bandwidthLimit: n(quotas, 'TotalNetLimit'), bandwidthWeight: n(quotas, 'TotalNetWeight') }, fees, action: evidence })
}

return { tronOperationNetwork, readTronActionObservations, readTronResourceSnapshot }
}
export type TronReadFact<T> = Readonly<{ state: 'observed'; value: T } | { state: 'unavailable'; fact: string }>
export interface TronDelegationPeers {
  readonly from: readonly string[]
  readonly to: readonly string[]
}
export interface TronResourceSnapshot {
  readonly chainGid: string
  readonly sourceAddress: string
  readonly observedAt: number
  readonly block: TronActionObservations['block']
  readonly owner: TronAccountObservation | undefined
  readonly energy: TronReadFact<TronResourceQuota>
  readonly stakeBandwidth: TronReadFact<TronResourceQuota>
  readonly freeBandwidth: TronReadFact<TronResourceQuota>
  readonly totals: TronReadFact<TronActionObservations['totals']>
  readonly globalFreeAvailability: 'unavailable'
  readonly peers: TronReadFact<TronDelegationPeers>
  readonly fees: TronReadFact<TronActionObservations['fees']>
  readonly writeReadiness: 'not-evaluated'
}

