import { describe, expect, it } from 'vitest'
import { EVM_DELEGATE_ADDRESS, HANDLE_OPS_VECTOR, INGREDIENT_VECTORS, hexToBase64 } from './evm-ingredient.fixtures.js'
import { decodeIngredient, handleOpsCalldata } from './codec.js'

const ZERO_DELEGATE = `0x${'0'.repeat(40)}`

describe('decodeIngredient', () => {
  it('decodes the first-transfer vector: an action plus a delegate-installation authorization', () => {
    const ingredient = decodeIngredient(hexToBase64(INGREDIENT_VECTORS.firstTransferHex))

    expect(ingredient.version).toBe(1n)
    expect(ingredient.action).toEqual({
      userOps: HANDLE_OPS_VECTOR.userOpsHex,
      delegateNonce: HANDLE_OPS_VECTOR.delegateNonce,
      r: HANDLE_OPS_VECTOR.r,
      vs: HANDLE_OPS_VECTOR.vs,
    })
    expect(ingredient.authorization).toEqual({
      chainId: HANDLE_OPS_VECTOR.chainId,
      delegate: EVM_DELEGATE_ADDRESS,
      nonce: 1n,
      yParity: 0,
      r: 'f2eaa40112e5fd6509b9364e205b17406ddd3cb0137d204d72af7d3300a8c1ce',
      s: '22f693087ec13396f580bcd6db6f918226273955276504e42e520c572fc2a00c',
    })
  })

  it('decodes the later-transfer vector: an action only, no authorization', () => {
    const ingredient = decodeIngredient(hexToBase64(INGREDIENT_VECTORS.laterTransferHex))

    expect(ingredient.action).toEqual({
      userOps: HANDLE_OPS_VECTOR.userOpsHex,
      delegateNonce: HANDLE_OPS_VECTOR.delegateNonce,
      r: HANDLE_OPS_VECTOR.r,
      vs: HANDLE_OPS_VECTOR.vs,
    })
    expect(ingredient.authorization).toBeUndefined()
  })

  it('decodes the revocation vector: an authorization tuple naming the zero delegate, no action', () => {
    const ingredient = decodeIngredient(hexToBase64(INGREDIENT_VECTORS.revocationHex))

    expect(ingredient.action).toBeUndefined()
    expect(ingredient.authorization).toEqual({
      chainId: HANDLE_OPS_VECTOR.chainId,
      delegate: ZERO_DELEGATE,
      nonce: 2n,
      yParity: 1,
      r: 'f2eaa40112e5fd6509b9364e205b17406ddd3cb0137d204d72af7d3300a8c1ce',
      s: '22f693087ec13396f580bcd6db6f918226273955276504e42e520c572fc2a00c',
    })
  })
})

describe('handleOpsCalldata', () => {
  it('builds the reference transaction calldata from the decoded first-transfer action', () => {
    const ingredient = decodeIngredient(hexToBase64(INGREDIENT_VECTORS.firstTransferHex))
    if (ingredient.action === undefined) throw new Error('test fixture carries no action')

    const calldata = handleOpsCalldata(ingredient.action.userOps, ingredient.action.r, ingredient.action.vs)

    expect(calldata).toBe(`0x${HANDLE_OPS_VECTOR.calldataHex}`)
    expect((calldata.length - 2) / 2).toBe(228)
  })
})

// Hand-built malformed wire messages, one per refusal `decodeIngredient`
// names. Built from the same primitives `chain/evm`'s own encoder uses
// (uvarint field count, then per-field uvarint length + bytes) rather than
// mutating a golden vector, so each test states exactly which single fact
// is wrong.
function uvarintBytes(value: number): number[] {
  const bytes: number[] = []
  let remaining = value
  for (;;) {
    const low7 = remaining % 128
    remaining = Math.floor(remaining / 128)
    if (remaining > 0) {
      bytes.push(low7 | 0x80)
    } else {
      bytes.push(low7)
      return bytes
    }
  }
}

function rawBytesOf(hex: string): number[] {
  const bytes: number[] = []
  for (let i = 0; i < hex.length; i += 2) bytes.push(parseInt(hex.slice(i, i + 2), 16))
  return bytes
}

function field(content: number[]): number[] {
  return [...uvarintBytes(content.length), ...content]
}

function uint64Field(value: number): number[] {
  const content = new Array<number>(8).fill(0)
  let remaining = value
  for (let i = 7; i >= 0; i--) {
    content[i] = remaining % 256
    remaining = Math.floor(remaining / 256)
  }
  return field(content)
}

function hashField(hex: string): number[] {
  return field(rawBytesOf(hex))
}

function stringField(text: string): number[] {
  return field(Array.from(text, (char) => char.charCodeAt(0)))
}

function encodeMessage(fields: number[][], fieldCountOverride?: number): string {
  const flat = fields.flat()
  const bytes = [...uvarintBytes(fieldCountOverride ?? fields.length), ...flat]
  return hexToBase64(bytes.map((byte) => byte.toString(16).padStart(2, '0')).join(''))
}

const R32 = '11'.repeat(32)
const S32 = '22'.repeat(32)

describe('decodeIngredient refusals', () => {
  it('refuses a version other than 1', () => {
    const message = encodeMessage([
      uint64Field(2), // version
      uint64Field(0), // hasAction
      uint64Field(1), // hasAuthorization
      uint64Field(11155111),
      stringField(ZERO_DELEGATE),
      uint64Field(1),
      uint64Field(0),
      hashField(R32),
      hashField(S32),
    ])

    expect(() => decodeIngredient(message)).toThrow(/version 2, expected 1/)
  })

  it('refuses a presence flag other than 0 or 1', () => {
    const message = encodeMessage([uint64Field(1), uint64Field(2)])

    expect(() => decodeIngredient(message)).toThrow(/neither 0 nor 1/)
  })

  it('refuses a message carrying neither an action nor an authorization', () => {
    const message = encodeMessage([uint64Field(1), uint64Field(0), uint64Field(0)])

    expect(() => decodeIngredient(message)).toThrow(/neither an action nor an authorization/)
  })

  it('refuses a 32-byte component of another length', () => {
    const message = encodeMessage([
      uint64Field(1), // version
      uint64Field(1), // hasAction
      field(rawBytesOf('abcdabcd')), // userOps, arbitrary length
      uint64Field(0), // delegateNonce
      hashField(R32.slice(0, 62)), // r: 31 bytes, one short
      hashField(S32), // vs
      uint64Field(0), // hasAuthorization
    ])

    expect(() => decodeIngredient(message)).toThrow(/not a 32-byte field/)
  })

  it('refuses a y_parity outside {0,1}', () => {
    const message = encodeMessage([
      uint64Field(1), // version
      uint64Field(0), // hasAction
      uint64Field(1), // hasAuthorization
      uint64Field(11155111),
      stringField(ZERO_DELEGATE),
      uint64Field(1), // nonce
      uint64Field(7), // yParity, invalid
      hashField(R32),
      hashField(S32),
    ])

    expect(() => decodeIngredient(message)).toThrow(/y_parity is 7, neither 0 nor 1/)
  })

  it('refuses trailing bytes after the last declared field', () => {
    // A validly-structured authorization-only message, with one stray byte
    // appended that no declared field accounts for.
    const validMessage = encodeMessage([
      uint64Field(1),
      uint64Field(0),
      uint64Field(1),
      uint64Field(11155111),
      stringField(ZERO_DELEGATE),
      uint64Field(1),
      uint64Field(0),
      hashField(R32),
      hashField(S32),
    ])
    const bytes = Uint8Array.from(atob(validMessage), (char) => char.charCodeAt(0))
    const withTrailingByte = new Uint8Array(bytes.length + 1)
    withTrailingByte.set(bytes)
    withTrailingByte[bytes.length] = 0xff
    const trailing = btoa(String.fromCharCode(...withTrailingByte))

    expect(() => decodeIngredient(trailing)).toThrow(/trailing bytes/)
  })

  it('refuses a field count that does not match what was read', () => {
    const message = encodeMessage(
      [
        uint64Field(1), // version
        uint64Field(1), // hasAction
        field(rawBytesOf('abcdabcd')),
        uint64Field(0),
        hashField(R32),
        hashField(S32),
        uint64Field(0), // hasAuthorization
      ],
      6, // header claims 6 fields; 7 are actually present
    )

    expect(() => decodeIngredient(message)).toThrow(/declares 6 fields, but 7 were read/)
  })
})

describe('current pinned codec restrictions', () => {
  it('rejects a non-minimal canonical varint', () => {
    const raw = INGREDIENT_VECTORS.laterTransferHex
    expect(() => decodeIngredient(hexToBase64(`8700${raw.slice(2)}`))).toThrow('non-minimal')
  })
  it('rejects delegate nonce above canonical int64', () => {
    const raw = INGREDIENT_VECTORS.laterTransferHex.replace('08000000000000000020ad', '08800000000000000020ad')
    expect(() => decodeIngredient(hexToBase64(raw))).toThrow('int64')
  })
  it('rejects authorization nonce above canonical int64', () => {
    const raw = INGREDIENT_VECTORS.revocationHex.replace('08000000000000000208', '08800000000000000008')
    expect(() => decodeIngredient(hexToBase64(raw))).toThrow('int64')
  })
  it('rejects high-S packed action signature', () => {
    const raw = INGREDIENT_VECTORS.laterTransferHex.replace(HANDLE_OPS_VECTOR.vs, 'f'.repeat(64))
    expect(() => decodeIngredient(hexToBase64(raw))).toThrow('high-S')
  })
})
