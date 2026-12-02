import type { RpcTextReader } from '../../contracts/preparation.js'
import { readJson, rpcRecord } from '../../internal/rpc-json.js'

export interface BitcoinFeeRate {
  readonly numerator: bigint
  readonly denominator: bigint
}
/** BTC/kvB × 100000 = sat/vB, preserving the decimal token exactly. */
export function bitcoinFeeRate(value: unknown): BitcoinFeeRate {
  if (typeof value !== 'string' || value.length > 128)
    throw new Error('Bitcoin fee estimate unavailable')
  const match = /^(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d{1,2}))?$/.exec(value)
  if (!match) throw new Error('Bitcoin fee estimate unavailable')
  const fraction = match[2] || ''
  const exponent = Number(match[3] || '0')
  const raw = BigInt(match[1] + fraction)
  if (raw === 0n) throw new Error('Bitcoin fee estimate unavailable')
  const scale = fraction.length - exponent
  const denominator = scale > 0 ? 10n ** BigInt(scale) : 1n
  const scaled = scale < 0 ? raw * 10n ** BigInt(-scale) : raw

  const numerator = scaled * 100000n
  if (numerator <= denominator) return { numerator: 1n, denominator: 1n }
  return { numerator, denominator }
}
export function createBitcoinRpc(url: string, readRpcText: RpcTextReader) {
  let id = 0
  async function call(method: string, params: unknown[], signal?: AbortSignal) {
    const requestId = ++id
    const body = readJson(
      await readRpcText(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: requestId, method, params }),
      }, { signal }),
    )
    signal?.throwIfAborted()
    if (
      body.jsonrpc !== '2.0' ||
      body.id !== String(requestId) ||
      body.error ||
      body.result === undefined
    )
      throw new Error('Bitcoin RPC failed or unrelated response')
    return body.result
  }
  return {
    async genesis(signal?: AbortSignal) {
      const hash = await call('getblockhash', [0], signal)
      if (typeof hash !== 'string' || !/^[0-9a-f]{64}$/.test(hash))
        throw new Error('Invalid Bitcoin genesis')
      return `bip122:${hash.slice(0, 32)}`
    },
    async feeRate(signal?: AbortSignal) {
      const result = rpcRecord(await call('estimatesmartfee', [6, 'CONSERVATIVE'], signal))
      if (result.errors !== undefined) throw new Error('Bitcoin fee estimate unavailable')
      return bitcoinFeeRate(result.feerate)
    },
  }
}
