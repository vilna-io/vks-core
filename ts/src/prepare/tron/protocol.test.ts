import { expect, it } from 'vitest'
import { encodeTronRawData } from './protocol.js'
import { tronFeePreview } from './fees.js'
const address = 'TLp1jDAbvv2bPdj9XHHuUiuoorUmRVez59'
const recipientAddress = 'TDt1LWeDbs6ymSN5Bo4mW72wrnwAU64Cme'
const params = {
  family: 'tron' as const,
  ref_block_bytes: 'df92',
  ref_block_hash: '9f8fe8390967f1e7',
  timestamp_unix_ms: 1788635338323,
  expiration_unix_ms: 1788635397000,
}
const raw =
  '0a02df9222089f8fe8390967f1e74088f7e89787345a66080112620a2d747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e5472616e73666572436f6e747261637412310a154176ec3ac28f2a9f485251dba865ff01c81748c2d21215412ae4afab0e243534eb38a941f5385145ea3a696418bd0170d3ace5978734'
it('ports the real Nile raw_data protobuf source golden, including variable-length amount', async () => {
  const bytes = await encodeTronRawData(address, { ...params, action: { kind: 'transfer', to: recipientAddress, amount: '189' } })
  expect(bytes).toBe(raw)
})
it('keeps amount varint and signed protobuf container sizes nondecreasing at boundaries', async () => {
  const amounts = ['127', '128', '16383', '16384', '9223372036854775807']
  const sizes = await Promise.all(amounts.map(async amount => (await encodeTronRawData(address, { ...params, action: { kind: 'transfer', to: recipientAddress, amount } })).length / 2))
  expect(sizes).toEqual([131, 132, 132, 133, 139])
  expect(tronFeePreview(127, {
    transactionFee: '1', createAccountFee: '1', createSystemFee: '0', createBandwidthRate: '1',
  }, { stake: '0', free: '0' }, false).signedBytes).toBe(196)
  expect(tronFeePreview(128, {
    transactionFee: '1', createAccountFee: '1', createSystemFee: '0', createBandwidthRate: '1',
  }, { stake: '0', free: '0' }, false).signedBytes).toBe(198)
})
it('uses whole-transaction bandwidth charging, stake/free separate buckets, activation and conservative reserve', () => {
  const fees = {
    transactionFee: '1000',
    createAccountFee: '100000',
    createSystemFee: '1000000',
    createBandwidthRate: '1',
  }
  const result = tronFeePreview(140, fees, { stake: '100', free: '100' }, false)
  expect(result).toMatchObject({
    bandwidth: '274',
    estimatedFeeBase: '274000',
    reserveBase: '274000',
    feeCap: false,
  })
  expect(tronFeePreview(140, fees, { stake: '1000', free: '0' }, true)).toMatchObject({
    estimatedFeeBase: '1000000',
    reserveBase: '1100000',
    activation: true,
  })
  expect(tronFeePreview(140, fees, { stake: '0', free: '1000' }, true).estimatedFeeBase).toBe(
    '1100000',
  )
})
