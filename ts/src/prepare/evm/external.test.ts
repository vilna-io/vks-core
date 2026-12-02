import { expect, it } from 'vitest'
import { keccak_256 } from '@noble/hashes/sha3.js'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js'
import { addr, authorization, parseSignature, signTyped } from 'micro-eth-signer'
import { inspectIngredient } from './ingredient.js'
import { delegate as delegateConfig } from './evm-test.fixtures.js'
const key = `0x${'0'.repeat(63)}1`,
  other = `0x${'0'.repeat(63)}2`
const chainId = 11155111n,
  sourceAddress = addr.fromPrivateKey(key),
  sponsorAddress = addr.fromPrivateKey(other)
const context = { chainGid: `eip155:${String(chainId)}`, sourceAddress, sponsorAddress }
const to = `0x${'3'.repeat(40)}`,
  delegate = delegateConfig.address
const word = (n: bigint | number) => BigInt(n).toString(16).padStart(64, '0')
function fixture(
  data: string,
  authorizer = key,
  actionSigner = key,
  value = 0n,
  authorize = true,
) {
  const bytes = to.slice(2) + word(value) + word(data.length / 2) + data
  const sig = parseSignature(signTyped({
    domain: { chainId, verifyingContract: sourceAddress },
    types: {
      HandleOps: [
        { name: 'data', type: 'bytes32' },
        { name: 'nonce', type: 'uint256' },
        { name: 'sponsor', type: 'address' },
      ],
    },
    primaryType: 'HandleOps',
    message: { data: `0x${bytesToHex(keccak_256(hexToBytes(bytes)))}`, nonce: 7n, sponsor: sponsorAddress },
  }, actionSigner, false))
  const authSig = authorization.sign({ chainId, address: delegate, nonce: 3n }, authorizer, false)
  const uint = (n: bigint | number) =>
    Buffer.from(BigInt(n).toString(16).padStart(16, '0'), 'hex')
  const fields = [
    uint(1),
    uint(1),
    Buffer.from(bytes, 'hex'),
    uint(7),
    Buffer.from(word(sig.r), 'hex'),
    Buffer.from(word(sig.s | (BigInt(sig.yParity) << 255n)), 'hex'),
    uint(authorize ? 1 : 0),
    ...(authorize
      ? [
          uint(chainId),
          Buffer.from(delegate),
          uint(3),
          uint(authSig.yParity),
          Buffer.from(word(authSig.r), 'hex'),
          Buffer.from(word(authSig.s), 'hex'),
        ]
      : []),
  ]
  const varint = (n: number) =>
    n < 128
      ? Buffer.from([n])
      : Buffer.from([(n % 128) | 128, Math.floor(n / 128)])
  return Buffer.concat([
    varint(fields.length),
    ...fields.flatMap((f) => [varint(f.length), f]),
  ]).toString('base64')
}
it('accepts a signed external artifact without requiring a transaction ID', () => {
  const raw = fixture(`a9059cbb${'0'.repeat(24)}${to.slice(2)}${word(123)}`)
  expect(inspectIngredient(raw, context, delegateConfig)).toMatchObject({
    state: 'verified',
    rawTx: raw,
    accountNonce: '3',
    delegateNonce: '7',
  })
})
it('valid authorization by another account cannot authorize selected source even with valid selected-source action', () => {
  expect(inspectIngredient(fixture('', other), context, delegateConfig)).toMatchObject({
    state: 'unsupported',
    reason: expect.stringContaining('Authorization does not belong') as unknown,
  })
})
it('valid other-account action is not selected-source proof', () => {
  expect(inspectIngredient(fixture('', key, other), context, delegateConfig)).toMatchObject({
    state: 'unsupported',
    reason: expect.stringContaining('Action does not belong') as unknown,
  })
})
it('accepts opaque signed calls without inventing a transfer summary', () => {
  expect(inspectIngredient(fixture('deadbeef'), context, delegateConfig)).toMatchObject({
    state: 'verified',
    kind: 'sponsor_envelope',
  })
})
it('installed-delegate ingredients prove action without claiming account nonce', () => {
  expect(
    inspectIngredient(fixture('', key, key, 1n, false), context, delegateConfig),
  ).toMatchObject({ state: 'verified', delegateNonce: '7' })
  expect(
    inspectIngredient(fixture('', key, key, 1n, false), context, delegateConfig),
  ).not.toHaveProperty('accountNonce')
})
