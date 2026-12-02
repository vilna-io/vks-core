import { keccak_256 } from '@noble/hashes/sha3.js'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js'
import { addr, authorization, recoverAddressTyped, serializeSignature } from 'micro-eth-signer'
import { initSig, recoverPublicKey } from 'micro-eth-signer/utils.js'
import { evmAddress } from './rpc.js'
import { decodeIngredient } from './codec.js'

export interface EvmDelegate { readonly address: string; readonly nonceSlot: string }
export interface IngredientContext { chainGid: string; sourceAddress: string; sponsorAddress: string }
export type IngredientProof =
  | { state: 'verified'; rawTx: string; kind: 'sponsor_envelope' | 'sponsor_delegation'; context: Readonly<IngredientContext>; accountNonce?: string; delegateNonce?: string }
  | { state: 'unsupported'; reason: string }

/** Proves source/chain/payer and authorization binding, not the inner business action. */
export function inspectIngredient(rawTx: string, context: IngredientContext, delegate: EvmDelegate | undefined): IngredientProof {
  try {
    const source = evmAddress(context.sourceAddress)
    const payer = evmAddress(context.sponsorAddress)
    if (!delegate || source === payer || !/^eip155:[1-9][0-9]*$/.test(context.chainGid)) throw new Error('Unsupported network or payer')
    const { action, authorization: auth } = decodeIngredient(rawTx)
    const chainId = BigInt(context.chainGid.slice(7))
    if (auth) {
      const expected = action ? delegate.address : `0x${'0'.repeat(40)}`
      if (auth.chainId !== chainId || evmAddress(auth.delegate) !== evmAddress(expected)) throw new Error('Authorization chain or delegate mismatch')
      const digest = authorization.getHash({ chainId, address: auth.delegate, nonce: auth.nonce })
      const s = BigInt(`0x${auth.s}`)
      // Preserve the existing verifier's S boundary; getAuthority enforces a stricter low-S policy.
      if (s >= 1n << 255n) throw new Error('Unsupported authorization signature S')
      const signature = initSig({ r: BigInt(`0x${auth.r}`), s }, auth.yParity)
      if (evmAddress(addr.fromPublicKey(recoverPublicKey(signature, digest))) !== source) throw new Error('Authorization does not belong to selected source')
    }
    if (action) {
      const vs = BigInt(`0x${action.vs}`)
      const signature = serializeSignature({ r: BigInt(`0x${action.r}`), s: vs & ((1n << 255n) - 1n), yParity: Number(vs >> 255n) })
      const recovered = recoverAddressTyped(signature, {
        domain: { chainId, verifyingContract: source },
        types: { HandleOps: [{ name: 'data', type: 'bytes32' }, { name: 'nonce', type: 'uint256' }, { name: 'sponsor', type: 'address' }] },
        primaryType: 'HandleOps',
        message: { data: `0x${bytesToHex(keccak_256(hexToBytes(action.userOps)))}`, nonce: action.delegateNonce, sponsor: payer },
      })
      if (evmAddress(recovered) !== source) throw new Error('Action does not belong to selected source, chain and payer')
      const bytes = action.userOps
      if (bytes.length < 168 || BigInt(`0x${bytes.slice(104, 168)}`) !== BigInt((bytes.length - 168) / 2)) throw new Error('Unsupported packed operation')
    } else if (!auth) throw new Error('Missing revocation authorization')
    return Object.freeze({ state: 'verified', rawTx, kind: action ? 'sponsor_envelope' : 'sponsor_delegation', context: Object.freeze({ ...context }), ...(auth ? { accountNonce: auth.nonce.toString() } : {}), ...(action ? { delegateNonce: action.delegateNonce.toString() } : {}) })
  } catch (error) {
    return { state: 'unsupported', reason: error instanceof Error ? error.message : 'Ingredient authority cannot be verified' }
  }
}
