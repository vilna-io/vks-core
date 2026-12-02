import { afterEach, expect, it, vi } from 'vitest'
import { createTronRpc } from './rpc.js'

const requiredFees = [
  { key: 'getTransactionFee', value: 1000 },
  { key: 'getCreateAccountFee', value: 100000 },
  { key: 'getCreateNewAccountFeeInSystemContract', value: 1000000 },
  { key: 'getCreateNewAccountBandwidthRate', value: 1 },
]
const expectedFees = {
  transactionFee: '1000',
  createAccountFee: '100000',
  createSystemFee: '1000000',
  createBandwidthRate: '1',
}

function respond(chainParameter: unknown) {
  vi.stubGlobal('fetch', () => Promise.resolve(new Response(JSON.stringify({ chainParameter }))))
  return createTronRpc('https://tron.example', async (url, init) => (await fetch(url, init)).text()).fees()
}

afterEach(() => vi.unstubAllGlobals())

it('prepares the four fees when Nile returns an unrelated negative parameter', async () => {
  await expect(respond([
    ...requiredFees,
    { key: 'getRemoveThePowerOfTheGr', value: -1 },
  ])).resolves.toEqual(expectedFees)
})

it.each([-1, 3, 1.5, 'not a fee', {}, [], null, true])(
  'ignores unrelated parameter values (%j) without interpreting them as fees', async value => {
    await expect(respond([...requiredFees, { key: 'futureParameter', value }]))
      .resolves.toEqual(expectedFees)
  },
)

it.each(requiredFees.map(fee => fee.key))('refuses missing required fee %s', async key => {
  await expect(respond(requiredFees.filter(fee => fee.key !== key)))
    .rejects.toMatchObject({ code: 'source-unavailable', details: { reason: 'invalid-response' } })
})

it.each([-1, 1.5, null, true, {}, [], '', '01', '1e3', '9223372036854775808'])(
  'refuses malformed required fee (%j)', async value => {
    await expect(respond([
      { key: 'getTransactionFee', value },
      ...requiredFees.slice(1),
    ])).rejects.toMatchObject({ code: 'source-unavailable', details: { reason: 'invalid-response' } })
  },
)

it('ignores duplicate unknown keys with unrelated values', async () => {
  await expect(respond([
    ...requiredFees,
    { key: 'futureParameter', value: -1 },
    { key: 'futureParameter', value: {} },
  ])).resolves.toEqual(expectedFees)
})

it.each(requiredFees.map(fee => fee.key))('refuses duplicate required fee %s', async key => {
  await expect(respond([...requiredFees, { key, value: 1000 }]))
    .rejects.toMatchObject({ code: 'source-unavailable', details: { reason: 'invalid-response' } })
})

it('preserves omitted protobuf zero and the exact int64 maximum fee', async () => {
  await expect(respond([
    { key: 'getTransactionFee' },
    { key: 'getCreateAccountFee', value: '9223372036854775807' },
    ...requiredFees.slice(2),
  ])).resolves.toEqual({
    ...expectedFees,
    transactionFee: '0',
    createAccountFee: '9223372036854775807',
  })
})

it('preserves a numeric wire fee beyond Number precision', async () => {
  const body = JSON.stringify({ chainParameter: [
    { key: 'getTransactionFee', value: 'WIRE_NUMBER' },
    ...requiredFees.slice(1),
  ] }).replace('"WIRE_NUMBER"', '9007199254740993')
  vi.stubGlobal('fetch', () => Promise.resolve(new Response(body)))
  await expect(createTronRpc('https://tron.example', async (url, init) => (await fetch(url, init)).text()).fees()).resolves.toEqual({
    ...expectedFees,
    transactionFee: '9007199254740993',
  })
})

it.each([null, {}, [{ value: 1 }], [null]])(
  'refuses malformed chain parameter structure (%j)', async rows => {
    await expect(respond(rows)).rejects.toThrow()
  },
)

it.each(['0', '9007199254740993', '9223372036854775807'])(
  'sends contract call value %s as an exact numeric JSON token', async amount => {
    let observed: { type: string; token: string | undefined } | undefined
    const rpc = createTronRpc('https://tron.example', async (_url, init) => {
      JSON.parse(String(init?.body), (key, value: unknown, context?: { source: string }) => {
        if (key === 'call_value') observed = { type: typeof value, token: context?.source }
        return value
      })
      return '{"result":{"result":true},"energy_required":15376}'
    })
    await rpc.read('estimateenergy', { call_value: amount, data: '095ea7b3', visible: true })
    expect(observed).toEqual({ type: 'number', token: amount })
  },
)
