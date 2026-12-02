import { signedRevocation } from './revocation.fixtures.js'
import { describe, expect, it } from 'vitest'
import { inspectIngredient } from './ingredient.js'
import { prepareEvm } from './prepare.js'
import { chain, source, sponsor, delegate, node, input } from './evm-test.fixtures.js'
import { HANDLE_OPS_VECTOR, INGREDIENT_VECTORS, hexToBase64 } from './evm-ingredient.fixtures.js'
const context = { chainGid: chain, sourceAddress: source, sponsorAddress: sponsor }
describe('opaque ingredient authority', () => {
  it('proves both first-use signatures without classifying the signed operation', async () => {
    const raw = hexToBase64(INGREDIENT_VECTORS.firstTransferHex)
    expect(inspectIngredient(raw, context, delegate)).toEqual({ state: 'verified', rawTx: raw, kind: 'sponsor_envelope', context, accountNonce: '1', delegateNonce: '0' })
    const { deps, calls } = node({ eth_getBalance: '0x0' })
    const result = await prepareEvm(input({ sourceAddress: sponsor, action: { kind: 'sponsor_envelope', to: source, ingredient: raw, payment: { mode: 'self' } } }), deps)
    expect(result.parameters.action).toMatchObject({ kind: 'sponsor_envelope', ingredient: raw, to: source, payment: { mode: 'self', nonce: '1', gas_limit: '26250' } })
    expect(calls.find(call => call.method === 'eth_estimateGas')?.params[0]).toMatchObject({ from: sponsor, to: source, value: '0x0', data: `0x${HANDLE_OPS_VECTOR.calldataHex}`, authorizationList: [{ chainId: '0xaa36a7', nonce: '0x1', address: delegate.address }] })
    expect(calls.filter(call => call.method === 'eth_getBalance').map(call => call.params[0])).toEqual([sponsor.toLowerCase()])
  })
  it.each([
    { sourceAddress: sponsor },
    { sponsorAddress: source },
    { chainGid: 'eip155:1' },
  ])('refuses valid signatures bound to different context %j', change => {
    expect(inspectIngredient(hexToBase64(INGREDIENT_VECTORS.firstTransferHex), { ...context, ...change }, delegate).state).toBe('unsupported')
  })
  it('rejects changed delegate and tampered packed payload without trusting a supplied summary', () => {
    const raw = hexToBase64(INGREDIENT_VECTORS.firstTransferHex)
    expect(inspectIngredient(raw, context, { ...delegate, address: sponsor })).toMatchObject({ state: 'unsupported' })
    const altered = INGREDIENT_VECTORS.laterTransferHex.replace(HANDLE_OPS_VECTOR.userOpsHex, '00' + HANDLE_OPS_VECTOR.userOpsHex.slice(2))
    expect(inspectIngredient(hexToBase64(altered), context, delegate)).toMatchObject({ state: 'unsupported' })
  })
  it('refuses the upstream revocation shape vector as an authority proof', () => {
    expect(inspectIngredient(hexToBase64(INGREDIENT_VECTORS.revocationHex), context, delegate)).toMatchObject({ state: 'unsupported' })
  })
})
it('estimates sponsor_delegation from the real payer using a signed zero-delegate authorization', async () => {
  const { rawTx, sourceAddress } = signedRevocation()
  const context = { chainGid: chain, sourceAddress, sponsorAddress: sponsor }
  expect(inspectIngredient(rawTx, context, delegate)).toMatchObject({ state: 'verified', kind: 'sponsor_delegation', accountNonce: '2', rawTx })
  const { deps, calls } = node({ eth_getTransactionCount: '0x2', eth_getCode: `0xef0100${delegate.address.slice(2).toLowerCase()}` })
  const result = await prepareEvm(input({ sourceAddress: sponsor, action: { kind: 'sponsor_delegation', to: sourceAddress, ingredient: rawTx, payment: { mode: 'self' } } }), deps)
  expect(result.parameters.action).toMatchObject({ kind: 'sponsor_delegation', to: sourceAddress, ingredient: rawTx, payment: { mode: 'self', nonce: '2', gas_limit: '26250' } })
  expect(calls.find(call => call.method === 'eth_estimateGas')?.params[0]).toMatchObject({ from: sponsor, to: sourceAddress, value: '0x0', data: '0x', authorizationList: [{ chainId: '0xaa36a7', address: '0x' + '0'.repeat(40), nonce: '0x2' }] })
})
