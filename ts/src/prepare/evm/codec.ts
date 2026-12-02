// Canonical Ingredient read/estimate codec; conformance is pinned to Core vectors.
function base64ToHex(value: string): string {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value) || value.length > 1_000_000) throw new Error('EVM ingredient: invalid base64')
  return Array.from(atob(value), byte => byte.charCodeAt(0).toString(16).padStart(2, '0')).join('')
}

const UINT64_BYTES = 8
const HASH32_BYTES = 32

export interface EvmIngredientAction {
  /** The packed user operation this action signs over — opaque bytes, hex without a `0x` prefix, unpacked only by `handleOpsCalldata`. */
  readonly userOps: string
  /** The delegate nonce this action spends, not the account's EVM transaction nonce. */
  readonly delegateNonce: bigint
  /** The action signature's `r` component, hex, 64 characters. */
  readonly r: string
  /** The action signature's `vs` component (EIP-2098 compact form), hex, 64 characters. */
  readonly vs: string
}

export interface EvmIngredientAuthorization {
  readonly chainId: bigint
  /** Delegate contract address (`0x` followed by 40 hex digits). Verification checks it against the supported delegate allowlist. */
  readonly delegate: string
  /** The account's own EVM nonce this authorization tuple is signed for. */
  readonly nonce: bigint
  readonly yParity: 0 | 1
  /** The authorization signature's `r` component, hex, 64 characters. */
  readonly r: string
  /** The authorization signature's `s` component, hex, 64 characters. */
  readonly s: string
}

export interface EvmIngredient {
  readonly version: bigint
  /** Present for a sponsored transfer/ERC-20 action or a delegation revocation's own action half; absent for an ingredient carrying only an authorization tuple. */
  readonly action: EvmIngredientAction | undefined
  /** Present on an account's first sponsored use, or on a delegation revocation (whose "authorization" is the zero delegate); absent once an installed delegate needs no reinstalling. */
  readonly authorization: EvmIngredientAuthorization | undefined
}

interface Cursor {
  readonly bytes: Uint8Array
  offset: number
  fieldsRead: number
}

function readByte(cursor: Cursor): number {
  if (cursor.offset >= cursor.bytes.length) {
    throw new Error('EVM ingredient: truncated while reading a varint')
  }
  const value = cursor.bytes[cursor.offset]! // Bounds checked above.
  cursor.offset += 1
  return value
}

function readUvarint(cursor: Cursor): number {
  let result = 0
  for (let shift = 0; shift <= 49; shift += 7) {
    const byte = readByte(cursor)
    result += (byte & 0x7f) * 2 ** shift
    if (!Number.isSafeInteger(result)) throw new Error('EVM ingredient: oversized varint')
    if ((byte & 0x80) === 0) {
      if (shift > 0 && byte === 0) throw new Error('EVM ingredient: non-minimal varint')
      return result
    }
  }
  throw new Error('EVM ingredient: oversized varint')
}

function readField(cursor: Cursor): Uint8Array {
  const length = readUvarint(cursor)
  if (cursor.offset + length > cursor.bytes.length) {
    throw new Error('EVM ingredient: a field claims more bytes than remain')
  }
  const field = cursor.bytes.slice(cursor.offset, cursor.offset + length)
  cursor.offset += length
  cursor.fieldsRead += 1
  return field
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2)
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return bytes
}

function readUint64(cursor: Cursor, what: string): bigint {
  const field = readField(cursor)
  if (field.length !== UINT64_BYTES) {
    throw new Error(`EVM ingredient: ${what} is not an 8-byte Uint64 field`)
  }
  return BigInt(`0x${bytesToHex(field)}`)
}

function readHash32(cursor: Cursor, what: string): string {
  const field = readField(cursor)
  if (field.length !== HASH32_BYTES) {
    throw new Error(`EVM ingredient: ${what} is not a 32-byte field`)
  }
  return bytesToHex(field)
}

function readBit(cursor: Cursor, what: string): 0 | 1 {
  const value = readUint64(cursor, what)
  if (value !== 0n && value !== 1n) {
    throw new Error(`EVM ingredient: ${what} is ${String(value)}, neither 0 nor 1`)
  }
  return value === 1n ? 1 : 0
}

function readPresenceFlag(cursor: Cursor, what: string): boolean {
  return readBit(cursor, what) === 1
}

export function decodeIngredient(ingredientBase64: string): EvmIngredient {
  const cursor: Cursor = { bytes: hexToBytes(base64ToHex(ingredientBase64)), offset: 0, fieldsRead: 0 }

  const fieldCount = readUvarint(cursor)
  const version = readUint64(cursor, 'version')
  if (version !== 1n) {
    throw new Error(`EVM ingredient: version ${String(version)}, expected 1`)
  }

  const hasAction = readPresenceFlag(cursor, 'the action presence flag')
  let action: EvmIngredientAction | undefined
  if (hasAction) {
    const userOps = bytesToHex(readField(cursor))
    const delegateNonce = readUint64(cursor, 'delegate_nonce')
    const r = readHash32(cursor, "the action signature's r")
    const vs = readHash32(cursor, "the action signature's vs")
    if (delegateNonce > 0x7fffffffffffffffn) throw new Error('EVM ingredient: delegate_nonce exceeds int64')
    const halfOrder = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n
    if ((BigInt(`0x${vs}`) & ((1n << 255n) - 1n)) > halfOrder) throw new Error('EVM ingredient: high-S action signature')
    action = { userOps, delegateNonce, r, vs }
  }

  const hasAuthorization = readPresenceFlag(cursor, 'the authorization presence flag')
  let authorization: EvmIngredientAuthorization | undefined
  if (hasAuthorization) {
    const chainId = readUint64(cursor, 'chain_id')
    const delegate = new TextDecoder().decode(readField(cursor))
    const nonce = readUint64(cursor, 'the authorization nonce')
    const yParity = readBit(cursor, 'y_parity')
    const r = readHash32(cursor, "the authorization signature's r")
    const s = readHash32(cursor, "the authorization signature's s")
    if (chainId > 0x7fffffffffffffffn || nonce > 0x7fffffffffffffffn) throw new Error('EVM ingredient: authorization exceeds int64')
    authorization = { chainId, delegate, nonce, yParity, r, s }
  }

  if (!hasAction && !hasAuthorization) {
    throw new Error('EVM ingredient: carries neither an action nor an authorization')
  }
  if (cursor.fieldsRead !== fieldCount) {
    throw new Error(
      `EVM ingredient: header declares ${String(fieldCount)} fields, but ${String(cursor.fieldsRead)} were read`,
    )
  }
  if (cursor.offset !== cursor.bytes.length) {
    throw new Error('EVM ingredient: trailing bytes after the last declared field')
  }

  return { version, action, authorization }
}

const HANDLE_OPS_SELECTOR = '74fa4121'
const WORD_HEX_CHARS = 64
const WORD_BYTES = 32
const BYTES_ARGUMENT_OFFSET = 0x60

function wordHex(value: number): string {
  return value.toString(16).padStart(WORD_HEX_CHARS, '0')
}

export function handleOpsCalldata(userOps: string, r: string, vs: string): string {
  if (!/^(?:[0-9a-fA-F]{2})*$/.test(userOps) || !/^[0-9a-fA-F]{64}$/.test(r) || !/^[0-9a-fA-F]{64}$/.test(vs)) throw new Error('EVM ingredient: invalid calldata bytes')
  const userOpsBytes = hexToBytes(userOps)
  const paddedLength = Math.ceil(userOpsBytes.length / WORD_BYTES) * WORD_BYTES
  const padded = new Uint8Array(paddedLength)
  padded.set(userOpsBytes)

  return `0x${HANDLE_OPS_SELECTOR}${wordHex(BYTES_ARGUMENT_OFFSET)}${r}${vs}${wordHex(userOpsBytes.length)}${bytesToHex(padded)}`
}
