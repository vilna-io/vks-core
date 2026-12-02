import type { TronParameters as SDKTronParameters } from '../../contracts/models.js'
import { base58Payload } from '../../internal/base58.js'
import { readActionParameters } from '../../contracts/parameters.js'

export type TronParameters = SDKTronParameters
export type TronAction = TronParameters['action']
export type TronResource = Extract<TronAction, { kind: 'stake' }>['resource']

function varint(value: bigint): string {
  let hex = ''
  do {
    const byte = Number(value & 127n)
    value >>= 7n
    hex += (byte | (value ? 128 : 0)).toString(16).padStart(2, '0')
  } while (value)
  return hex
}
function bytes(field: number, value: string): string {
  return varint(BigInt(field * 8 + 2)) + varint(BigInt(value.length / 2)) + value
}
function integer(field: number, value: bigint): string {
  return value === 0n ? '' : varint(BigInt(field * 8)) + varint(value)
}
function ascii(value: string): string {
  return Array.from(new TextEncoder().encode(value), byte => byte.toString(16).padStart(2, '0')).join('')
}
async function address(value: string): Promise<string> {
  if (!/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(value)) throw new Error('Invalid Tron address')
  return base58Payload(value, 0x41)
}

/** Narrow open HTTP parameters without treating future variants as a transfer. */
export function normalizedTronParameters(value: unknown): TronParameters {
  const parsed = readActionParameters(value)
  if (parsed?.family !== 'tron') throw new Error('Invalid Tron parameters')
  const start = parsed.timestamp_unix_ms, end = parsed.expiration_unix_ms
  if (end <= start || end - start > 86400000) throw new Error('Invalid Tron time window')
  return parsed
}

/**
 * Deterministic gotron-sdk v0.27.1 raw_data, matching pinned core Prepare.
 * All proto3 zero defaults are omitted. Owner is supplied independently of the
 * action. No network identifier is encoded here. This performs no live checks.
 */
export async function encodeTronRawData(owner: string, input: TronParameters): Promise<string> {
  const parameters = normalizedTronParameters(input)
  const action = parameters.action
  let payload = bytes(1, await address(owner))
  let type: number, name: string
  let feeLimit = 0n
  switch (action.kind) {
    case 'transfer':
      type = 1; name = 'TransferContract'
      payload += bytes(2, await address(action.to)) + integer(3, BigInt(action.amount))
      break
    case 'trc20_transfer': {
      type = 31; name = 'TriggerSmartContract'
      const to = await address(action.to)
      const calldata = `a9059cbb${to.slice(2).padStart(64, '0')}${BigInt(action.amount).toString(16).padStart(64, '0')}`
      payload += bytes(2, await address(action.token)) + bytes(4, calldata)
      feeLimit = BigInt(action.fee_limit)
      break
    }
    case 'contract_call':
      type = 31; name = 'TriggerSmartContract'
      payload += bytes(2, await address(action.to)) + integer(3, BigInt(action.value))
      if (action.data !== '0x') payload += bytes(4, action.data.slice(2).toLowerCase())
      feeLimit = BigInt(action.fee_limit)
      break
    case 'account_create':
      type = 0; name = 'AccountCreateContract'
      payload += bytes(2, await address(action.to))
      break
    case 'stake':
    case 'unstake':
      type = action.kind === 'stake' ? 54 : 55
      name = action.kind === 'stake' ? 'FreezeBalanceV2Contract' : 'UnfreezeBalanceV2Contract'
      payload += integer(2, BigInt(action.amount)) + integer(3, action.resource === 'energy' ? 1n : 0n)
      break
    case 'delegate_resource':
    case 'undelegate_resource':
      type = action.kind === 'delegate_resource' ? 57 : 58
      name = action.kind === 'delegate_resource' ? 'DelegateResourceContract' : 'UnDelegateResourceContract'
      payload += integer(2, action.resource === 'energy' ? 1n : 0n) + integer(3, BigInt(action.amount)) + bytes(4, await address(action.to))
      break
    case 'withdraw_unstaked':
      type = 56; name = 'WithdrawExpireUnfreezeContract'
      break
    default:
      throw new Error('Unsupported Tron action')
  }
  const any = bytes(1, ascii(`type.googleapis.com/protocol.${name}`)) + bytes(2, payload)
  const contract = integer(1, BigInt(type)) + bytes(2, any)
  return bytes(1, parameters.ref_block_bytes) + bytes(4, parameters.ref_block_hash) +
    integer(8, BigInt(parameters.expiration_unix_ms)) + bytes(11, contract) +
    integer(14, BigInt(parameters.timestamp_unix_ms)) + integer(18, feeLimit)
}

/** Canonical intent is bounded to 1 MiB; allow bounded protobuf framing overhead.
 * This is an allocation cap, not a promise that every admitted payload relays. */
export const TRON_MAX_RAW_DATA_BYTES = 1024 * 1024 + 512
const maxSignedBytes = TRON_MAX_RAW_DATA_BYTES + 1 + 4 + 2 + 65

export function tronHex(value: Uint8Array): string {
  return Array.from(value, byte => byte.toString(16).padStart(2, '0')).join('')
}

/** Standard padded base64 only; reject whitespace, alternate alphabets and pad bits. */
export function decodeTronBase64(value: string, maximum: number): Uint8Array {
  if (!value || value.length > 4 * Math.ceil(maximum / 3) ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))
    throw new Error('Invalid Tron base64')
  const decoded = atob(value)
  if (decoded.length > maximum || btoa(decoded) !== value) throw new Error('Invalid Tron base64')
  return Uint8Array.from(decoded, char => char.charCodeAt(0))
}

/**
 * Closed signed Transaction envelope: exactly field 1 raw_data then field 2
 * signature, with minimal varints. Nested raw_data is verified by exact equality
 * against encodeTronRawData, rejecting unknown/duplicate fields, alternate
 * encodings and explicit default fields at every depth without recursive parsing.
 */
export function decodeTronTransaction(raw: string): Readonly<{ rawDataHex: string; signatureHex: string }> {
  const data = decodeTronBase64(raw, maxSignedBytes)
  let offset = 0
  function length(): number {
    let value = 0
    for (let count = 0; count < 4; count++) {
      if (offset >= data.length) throw new Error('Truncated Tron transaction')
      const byte = data[offset++]! // Bounds checked above.
      value += (byte & 127) * 2 ** (7 * count)
      if (byte < 128) {
        if (count && byte === 0) throw new Error('Nonminimal Tron length')
        return value
      }
    }
    throw new Error('Tron transaction length exceeds bounds')
  }
  function field(tag: number, maximum: number): Uint8Array {
    if (data[offset++] !== tag) throw new Error('Invalid Tron transaction envelope')
    const size = length()
    if (!size || size > maximum || offset + size > data.length) throw new Error('Invalid Tron field length')
    const value = data.slice(offset, offset + size)
    offset += size
    return value
  }
  const rawData = field(10, TRON_MAX_RAW_DATA_BYTES)
  const signature = field(18, 65)
  if (signature.length !== 65 || offset !== data.length) throw new Error('Invalid Tron signature envelope')
  return Object.freeze({ rawDataHex: tronHex(rawData), signatureHex: tronHex(signature) })
}
