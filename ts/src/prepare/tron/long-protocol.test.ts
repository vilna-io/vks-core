import { expect, it } from 'vitest'
import { decodeTronTransaction, encodeTronRawData } from './protocol.js'
const address = 'TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE'
function field(tag: number, size: number) {
 const bytes = [tag]
 do { const next = size & 127; size = Math.floor(size / 128); bytes.push(next | (size ? 128 : 0)) } while (size)
 return bytes
}
it('decodes a supported call well beyond two-byte protobuf lengths', async () => {
 const raw = await encodeTronRawData(address, { family: 'tron', ref_block_bytes: 'abcd', ref_block_hash: '0123456789abcdef', timestamp_unix_ms: 1, expiration_unix_ms: 2, action: { kind: 'contract_call', to: address, value: '0', data: '0x' + 'ab'.repeat(20000), fee_limit: '100' } })
 const bytes = Uint8Array.from(raw.match(/../g)!.map(byte => parseInt(byte, 16)))
 const framed = new Uint8Array([...field(10, bytes.length), ...bytes, 18, 65, ...new Uint8Array(65)])
 const encoded = btoa(Array.from(framed, byte => String.fromCharCode(byte)).join(''))
 expect(decodeTronTransaction(encoded)).toEqual({ rawDataHex: raw, signatureHex: '00'.repeat(65) })
})
