import { readJson, rpcInteger, rpcRecord } from '../../internal/rpc-json.js'
import type { RpcTextReader } from '../../contracts/preparation.js'
import { ActionPreparationError } from '../../contracts/preparation.js'
/** Validate adapter configuration once; endpoints never become preparation observations. */
export function validateTronRpcBase(rpcUrl: string): URL {
  let url: URL
  try {
    url = new URL(rpcUrl)
  } catch {
    throw new ActionPreparationError('invalid-input', { reason: 'invalid-value', path: ['endpoint'] })
  }
  // Inspect the original string too: URL.search/hash omit bare ? and # markers.
  if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password ||
    rpcUrl.includes('?') || rpcUrl.includes('#') || /^\s*https?:\/\/[^/?#]*@/i.test(rpcUrl)) {
    throw new ActionPreparationError('invalid-input', { reason: 'invalid-value', path: ['endpoint'] })
  }
  return url
}
const requiredFeeKeys = new Set([
  'getTransactionFee',
  'getCreateAccountFee',
  'getCreateNewAccountFeeInSystemContract',
  'getCreateNewAccountBandwidthRate',
])
export interface TronBlock { readonly height: string; readonly timestamp: string; readonly refBlockBytes: string; readonly refBlockHash: string }
export interface TronNativeFees { readonly transactionFee: string; readonly createAccountFee: string; readonly createSystemFee: string; readonly createBandwidthRate: string }
export interface TronRpc {
  read(path: string, body: Record<string, unknown>, signal?: AbortSignal): Promise<Record<string, unknown>>
  chainId(signal?: AbortSignal): Promise<string>
  block(signal?: AbortSignal): Promise<TronBlock>
  blockAt(height: string, signal?: AbortSignal): Promise<TronBlock>
  fees(signal?: AbortSignal): Promise<TronNativeFees>
  resources(address: string, signal?: AbortSignal): Promise<{ stake: string; free: string }>
  account(address: string, signal?: AbortSignal): Promise<{ active: boolean; balance: string }>
}
/** The node requires call_value as a JSON integer, including values above 2^53. */
function requestBody(body: Record<string, unknown>): string {
  if (body.call_value === undefined) return JSON.stringify(body)
  let json = '{'
  for (const key in body) {
    if (!Object.hasOwn(body, key) || body[key] === undefined) continue
    if (json.length > 1) json += ','
    json += `${JSON.stringify(key)}:${key === 'call_value' ? rpcInteger(body[key], 'call value') : JSON.stringify(body[key])}`
  }
  return `${json}}`
}
export function createTronRpc(url: string, readRpcText: RpcTextReader, options: { isAccessError?: (error: unknown) => boolean } = {}): TronRpc {
  validateTronRpcBase(url)
  async function post(path: string, body: Record<string, unknown>, signal?: AbortSignal) {
    signal?.throwIfAborted()
    let text: string
    try {
      text = await readRpcText(`${url.replace(/\/+$/, '')}/wallet/${path}`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: requestBody(body),
      }, { signal })
    } catch (error) {
      signal?.throwIfAborted()
      if (options.isAccessError?.(error) || error instanceof ActionPreparationError || (error instanceof Error && error.name === 'AbortError')) throw error
      throw new ActionPreparationError('source-unavailable', { reason: 'network' })
    }
    signal?.throwIfAborted()
    let result: Record<string, unknown>
    try { result = readJson(text) }
    catch { throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' }) }
    if (result.Error !== undefined || result.error !== undefined) throw new ActionPreparationError('source-unavailable', { reason: 'rpc-error' })
    return result
  }
  return {
    /** Operation observations validate each method before preparation. */
    read: post,
    async chainId(signal?: AbortSignal) {
      const genesis = await post('getblockbynum', { num: 0 }, signal)
      if (typeof genesis.blockID !== 'string' || !/^[0-9a-f]{64}$/.test(genesis.blockID))
        throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' })
      return `tron:${BigInt(`0x${genesis.blockID.slice(-8)}`).toString()}`
    },
    async block(signal?: AbortSignal) {
      const block = await post('getnowblock', {}, signal)
      const raw = rpcRecord(rpcRecord(block.block_header).raw_data)
      if (typeof block.blockID !== 'string' || !/^[0-9a-f]{64}$/.test(block.blockID))
        throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' })
      const height = rpcInteger(raw.number, 'block height')
      const timestamp = rpcInteger(raw.timestamp, 'block time', BigInt(Number.MAX_SAFE_INTEGER))
      return {
        height,
        timestamp,
        refBlockBytes: BigInt(height).toString(16).padStart(16, '0').slice(12),
        refBlockHash: block.blockID.slice(16, 32),
      }
    },
    async blockAt(height: string, signal?: AbortSignal) {
      const exactHeight = rpcInteger(height, 'reference block height', BigInt(Number.MAX_SAFE_INTEGER))
      const block = await post('getblockbynum', { num: Number(exactHeight) }, signal)
      const raw = rpcRecord(rpcRecord(block.block_header).raw_data)
      if (typeof block.blockID !== 'string' || !/^[0-9a-f]{64}$/.test(block.blockID)) {
        throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' })
      }
      const actualHeight = rpcInteger(raw.number === undefined ? '0' : raw.number, 'reference height')
      if (actualHeight !== exactHeight || BigInt(`0x${block.blockID.slice(0, 16)}`) !== BigInt(exactHeight)) {
        throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' })
      }
      return {
        height: exactHeight,
        timestamp: rpcInteger(raw.timestamp, 'reference time', BigInt(Number.MAX_SAFE_INTEGER)),
        refBlockBytes: BigInt(exactHeight).toString(16).padStart(16, '0').slice(12),
        refBlockHash: block.blockID.slice(16, 32),
      }
    },
    async fees(signal?: AbortSignal) {
      const response = await post('getchainparameters', {}, signal)
      if (!Array.isArray(response.chainParameter)) throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' })
      const parameters = new Map<string, unknown>()
      for (const entry of response.chainParameter) {
        const row = rpcRecord(entry)
        if (typeof row.key !== 'string') throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' })
        if (!requiredFeeKeys.has(row.key)) continue
        if (parameters.has(row.key))
          throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' })
        parameters.set(row.key, row.value)
      }
      const read = (name: string) => {
        if (!parameters.has(name)) throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' })
        const value = parameters.get(name)
        return rpcInteger(value === undefined ? '0' : value, 'chain parameter')
      }
      return {
        transactionFee: read('getTransactionFee'),
        createAccountFee: read('getCreateAccountFee'),
        createSystemFee: read('getCreateNewAccountFeeInSystemContract'),
        createBandwidthRate: read('getCreateNewAccountBandwidthRate'),
      }
    },
    async resources(address: string, signal?: AbortSignal) {
      const row = await post('getaccountresource', { address, visible: true }, signal)
      const available = (limit: string, used: string) => {
        const l = BigInt(rpcInteger(row[limit] ?? '0', limit)),
          u = BigInt(rpcInteger(row[used] ?? '0', used))
        return (l > u ? l - u : 0n).toString()
      }
      return {
        stake: available('NetLimit', 'NetUsed'),
        free: available('freeNetLimit', 'freeNetUsed'),
      }
    },
    async account(address: string, signal?: AbortSignal) {
      const row = await post('getaccount', { address, visible: true }, signal)
      if (Object.keys(row).length === 0) return { active: false, balance: '0' }
      if (row.address !== address) throw new ActionPreparationError('source-unavailable', { reason: 'invalid-response' })
      return { active: true, balance: rpcInteger(row.balance ?? '0', 'balance') }
    },
  }
}
