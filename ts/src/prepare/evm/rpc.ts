import type { RpcTextReader } from '../../contracts/preparation.js'

/** Read-only JSON RPC. There is deliberately no signing or broadcast method. */
export type EvmRpcErrorKind =
  | 'rpc'
  | 'revert'
  | 'unsupported'
  | 'http'
  | 'network'
  | 'malformed'
  | 'timeout'
export class EvmRpcError extends Error {
  constructor(
    readonly kind: EvmRpcErrorKind,
    message: string,
    readonly code?: number,
  ) {
    super(message)
    this.name = 'EvmRpcError'
  }
}
export class EvmEstimateError extends EvmRpcError {
  readonly origin = 'estimate' as const
  readonly cause: EvmRpcError
  constructor(error: EvmRpcError) {
    super(error.kind, error.message, error.code)
    this.name = 'EvmEstimateError'
    this.cause = error
  }
}
export function parseQuantity(value: unknown): bigint {
  if (
    typeof value !== 'string' ||
    !/^0x(?:0|[1-9a-fA-F][0-9a-fA-F]{0,63})$/.test(value)
  )
    throw new EvmRpcError('malformed', 'Invalid RPC quantity')
  return BigInt(value)
}
function bytes(value: unknown, name: string): string {
  if (typeof value !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/.test(value))
    throw new EvmRpcError('malformed', `Invalid RPC ${name} bytes`)
  return value.toLowerCase()
}
export function evmAddress(value: string): string {
  if (!/^0x[0-9a-fA-F]{40}$/.test(value)) throw new Error('Invalid EVM address')
  return value.toLowerCase()
}
export interface EvmAuthorizationEntry {
  chainId: string
  address: string
  nonce: string
  yParity: string
  r: string
  s: string
}
export interface EvmEstimateCall {
  from: string
  to: string
  value: string
  data: string
  authorizationList?: readonly EvmAuthorizationEntry[]
}
function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new EvmRpcError('malformed', 'Invalid RPC response')
  return value as Record<string, unknown>
}
function pendingBaseFee(history: unknown): bigint {
  const base = record(history).baseFeePerGas
  if (!Array.isArray(base) || base.length !== 2)
    throw new EvmRpcError('malformed', 'Missing fee history base fee')
  parseQuantity(base[0])
  return parseQuantity(base[1])
}
export interface EvmRpc {
  receipt(hash: string, signal?: AbortSignal): Promise<{ transactionHash: string; to: string; status: string; blockNumber: string } | null>
  chainId(signal?: AbortSignal): Promise<string>
  nonce(address: string, signal?: AbortSignal): Promise<string>
  balance(address: string, signal?: AbortSignal): Promise<string>
  tokenBalance(contract: string, owner: string, signal?: AbortSignal): Promise<string>
  code(address: string, signal?: AbortSignal): Promise<string>
  storage(address: string, slot: string, signal?: AbortSignal): Promise<string>
  fees(signal?: AbortSignal): Promise<{ max_fee_per_gas: string; max_priority_fee_per_gas: string }>
  baseFee(signal?: AbortSignal): Promise<string>
  estimate(tx: EvmEstimateCall, signal?: AbortSignal): Promise<string>
}
export function createEvmRpc(url: string, readRpcText: RpcTextReader, options: { isAccessError?: (error: unknown) => boolean } = {}): EvmRpc {
  let nextId = 0
  async function call(
    method: string,
    params: unknown[],
    signal?: AbortSignal,
    allowNull = false,
  ): Promise<unknown> {
    signal?.throwIfAborted()
    const id = ++nextId
    try {
      const text = await readRpcText(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
      }, { signal })
      const body = record(JSON.parse(text) as unknown)
      signal?.throwIfAborted()
      if (body.jsonrpc !== '2.0' || body.id !== id)
        throw new EvmRpcError('malformed', 'Unrelated RPC response')
      if ('error' in body) {
        if ('result' in body)
          throw new EvmRpcError('malformed', 'Ambiguous RPC result and error')
        const error = record(body.error)
        if (
          typeof error.code !== 'number' ||
          !Number.isSafeInteger(error.code) ||
          typeof error.message !== 'string'
        )
          throw new EvmRpcError('malformed', 'Invalid RPC error object')
        const code = error.code
        const message = error.message
        const kind =
          code === 3 || /revert|always failing/i.test(message)
            ? 'revert'
            : code === -32601 ||
                code === -32004 ||
                /unsupported|not supported|not implemented|unknown.*authorizationList/i.test(
                  message,
                )
              ? 'unsupported'
              : 'rpc'
        throw new EvmRpcError(
          kind,
          `RPC ${method}: ${message.split(/[\r\n]/, 1)[0]!.slice(0, 200)}`,
          code,
        )
      }
      if (allowNull && body.result === null) return null
      if (body.result === undefined || body.result === null)
        throw new EvmRpcError('malformed', 'Missing RPC result')
      return body.result
    } catch (error) {
      signal?.throwIfAborted()
      if (options.isAccessError?.(error) || (error instanceof Error && error.name === 'AbortError')) throw error
      if (error instanceof EvmRpcError) throw error
      if (error instanceof Error && 'kind' in error && (error.kind === 'http' || error.kind === 'network' || error.kind === 'timeout'))
        throw new EvmRpcError(error.kind, error.message, 'status' in error && typeof error.status === 'number' ? error.status : undefined)
      if (error instanceof SyntaxError)
        throw new EvmRpcError('malformed', 'Invalid RPC JSON')
      throw new EvmRpcError('network', 'RPC transport failed')
    }
  }
  return {
    async receipt(hash: string, signal?: AbortSignal) {
      if (!/^0x[0-9a-fA-F]{64}$/.test(hash))
        throw new Error('Invalid transaction hash')
      const result = await call(
        'eth_getTransactionReceipt',
        [hash],
        signal,
        true,
      )
      if (result === null) return null
      const receipt = record(result)
      if (
        typeof receipt.transactionHash !== 'string' ||
        !/^0x[0-9a-fA-F]{64}$/.test(receipt.transactionHash) ||
        typeof receipt.to !== 'string'
      )
        throw new EvmRpcError('malformed', 'Invalid receipt identity')
      evmAddress(receipt.to)
      const status = parseQuantity(receipt.status)
      if (status !== 0n && status !== 1n)
        throw new EvmRpcError('malformed', 'Invalid receipt status')
      parseQuantity(receipt.blockNumber)
      return {
        transactionHash: receipt.transactionHash,
        to: receipt.to,
        status: receipt.status as string,
        blockNumber: receipt.blockNumber as string,
      }
    },
    async chainId(signal?: AbortSignal) {
      return `eip155:${parseQuantity(await call('eth_chainId', [], signal)).toString()}`
    },
    async nonce(address: string, signal?: AbortSignal) {
      return parseQuantity(
        await call(
          'eth_getTransactionCount',
          [evmAddress(address), 'pending'],
          signal,
        ),
      ).toString()
    },
    async balance(address: string, signal?: AbortSignal) {
      return parseQuantity(
        await call('eth_getBalance', [evmAddress(address), 'pending'], signal),
      ).toString()
    },
    async tokenBalance(
      contract: string,
      owner: string,
      signal?: AbortSignal,
    ) {
      const word = bytes(
        await call(
          'eth_call',
          [
            {
              to: evmAddress(contract),
              data: `0x70a08231${evmAddress(owner).slice(2).padStart(64, '0')}`,
            },
            'pending',
          ],
          signal,
        ),
        'token balance',
      )
      if (word.length !== 66)
        throw new EvmRpcError('malformed', 'Invalid RPC token balance word')
      return BigInt(word).toString()
    },
    async code(address: string, signal?: AbortSignal) {
      return bytes(
        await call('eth_getCode', [evmAddress(address), 'latest'], signal),
        'code',
      )
    },
    async storage(address: string, slot: string, signal?: AbortSignal) {
      if (!/^0x[0-9a-fA-F]{64}$/.test(slot))
        throw new Error('Invalid EVM storage slot')
      const word = bytes(
        await call(
          'eth_getStorageAt',
          [evmAddress(address), slot, 'latest'],
          signal,
        ),
        'storage',
      )
      if (word.length !== 66)
        throw new EvmRpcError('malformed', 'Invalid RPC storage word')
      return BigInt(word).toString()
    },
    async fees(signal?: AbortSignal) {
      const [history, priority] = await Promise.all([
        call('eth_feeHistory', ['0x1', 'pending', []], signal),
        call('eth_maxPriorityFeePerGas', [], signal),
      ])
      const nextBase = pendingBaseFee(history)
      const tip = parseQuantity(priority)
      const max = 2n * nextBase + tip
      if (max >= 1n << 256n)
        throw new EvmRpcError('malformed', 'Fee exceeds uint256')
      return Object.freeze({
        max_fee_per_gas: max.toString(),
        max_priority_fee_per_gas: tip.toString(),
      })
    },
    async baseFee(signal?: AbortSignal) {
      return pendingBaseFee(
        await call('eth_feeHistory', ['0x1', 'pending', []], signal),
      ).toString()
    },
    async estimate(tx: EvmEstimateCall, signal?: AbortSignal) {
      evmAddress(tx.from)
      evmAddress(tx.to)
      parseQuantity(tx.value)
      bytes(tx.data, 'calldata')
      try {
        return parseQuantity(
          await call('eth_estimateGas', [tx, 'pending'], signal),
        ).toString()
      } catch (error) {
        if (error instanceof EvmRpcError)
          throw new EvmEstimateError(error)
        throw error
      }
    },
  }
}
