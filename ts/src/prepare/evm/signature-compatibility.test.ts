import { expect, it } from 'vitest'
import { inspectIngredient } from './ingredient.js'
import { delegate } from './evm-test.fixtures.js'

// Frozen ethers 6.17.0 vectors: independent of the replacement verifier.
it('preserves authorization chain and nonce beyond safe integers', () => {
  const rawTx = 'CQgAAAAAAAAAAQgAAAAAAAAAAAgAAAAAAAAAAQgAIAAAAAAAASoweDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAIf/////////8IAAAAAAAAAAAgHBwI2qa7X9B0IjeaAwq+X8FzvWHVuTvVnxnQ7mJ80/0gaYOA5Pb4uVmNli7nf0EeV+vfm3S5tmXJGNlLlFxY02w='
  const result = inspectIngredient(rawTx, { chainGid: 'eip155:9007199254740993', sourceAddress: '0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf', sponsorAddress: '0x2222222222222222222222222222222222222222' }, delegate)
  expect(result).toMatchObject({ state: 'verified', kind: 'sponsor_delegation', accountNonce: '9223372036854775807' })
})

it('accepts zero authorization nonce with parity one', () => {
  const rawTx = 'CQgAAAAAAAAAAQgAAAAAAAAAAAgAAAAAAAAAAQgAAAAAAKo2pyoweDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAIAAAAAAAAAAAIAAAAAAAAAAEgAJ3dfwQ9Dfxy+Esu6/wF7DoUph3VcOqxAhOFQGuAO0oga/oF0Xv+bt8rRF5Kv94Mmy4OCpF5TyJrbELGBwdkTNI='
  const result = inspectIngredient(rawTx, { chainGid: 'eip155:11155111', sourceAddress: '0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf', sponsorAddress: '0x2222222222222222222222222222222222222222' }, delegate)
  expect(result).toMatchObject({ state: 'verified', kind: 'sponsor_delegation', accountNonce: '0' })
})

it('preserves the existing authorization S boundary', () => {
  const rawTx = 'CQgAAAAAAAAAAQgAAAAAAAAAAAgAAAAAAAAAAQgAAAAAAKo2pyoweDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAIAAAAAAAAAAIIAAAAAAAAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEgf////////////////////11XbnNXpFAd3+kvRmgbIKE='
  const result = inspectIngredient(rawTx, { chainGid: 'eip155:11155111', sourceAddress: '0x2Ef7E9a69d5522F29ABf5ef361fB91f4A80Aa529', sponsorAddress: '0x2222222222222222222222222222222222222222' }, delegate)
  expect(result).toMatchObject({ state: 'verified', kind: 'sponsor_delegation', accountNonce: '2' })
})

it('rejects authorization S with the top bit set', () => {
  const rawTx = 'CQgAAAAAAAAAAQgAAAAAAAAAAAgAAAAAAAAAAQgAAAAAAKo2pyoweDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAIAAAAAAAAAAIIAAAAAAAAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEggAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
  const result = inspectIngredient(rawTx, { chainGid: 'eip155:11155111', sourceAddress: '0x2Ef7E9a69d5522F29ABf5ef361fB91f4A80Aa529', sponsorAddress: '0x2222222222222222222222222222222222222222' }, delegate)
  expect(result).toMatchObject({ state: 'unsupported' })
})

it('preserves typed action chain and nonce beyond safe integers', () => {
  const rawTx = 'BwgAAAAAAAAAAQgAAAAAAAAAAVQzMzMzMzMzMzMzMzMzMzMzMzMzMwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIf/////////8gqRth8iSwSLXpFKxjJ70ivsiGTBKUpqrDIKNg2JCzeHMg122qb4EMOJF+d6zK47hatl3C2Ly890KVKw7trQlaCqsIAAAAAAAAAAA='
  const context = { chainGid: 'eip155:9007199254740993', sourceAddress: '0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf', sponsorAddress: '0x2222222222222222222222222222222222222222' }
  expect(inspectIngredient(rawTx, context, delegate)).toMatchObject({ state: 'verified', delegateNonce: '9223372036854775807' })
  expect(inspectIngredient(rawTx, { ...context, chainGid: 'eip155:9007199254740992' }, delegate)).toMatchObject({ state: 'unsupported' })
})
