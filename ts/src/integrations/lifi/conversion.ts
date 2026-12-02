import { Psbt, Transaction } from 'bitcoinjs-lib'
import { sha256 } from '@noble/hashes/sha2.js'
import { ripemd160 } from '@noble/hashes/legacy.js'
import { hexToBytes } from '@noble/hashes/utils.js'
import { createBase58check } from '@scure/base'
import type { BitcoinParameters, TronParameters } from '../../contracts/models.js'
import { parseActionParameters } from '../../contracts/parameters.js'
import { bitcoinAddressScript } from '../../prepare/bitcoin/index.js'
import { encodeTronRawData, TRON_MAX_RAW_DATA_BYTES } from '../../prepare/tron/index.js'
import { fail, object, sameAddress } from './read.js'
export function closed(value: Record<string, unknown>, keys: readonly string[]) { for (const key of Object.keys(value)) if (!keys.includes(key)) fail('unsupported-format', `Unsupported execution field ${key}`) }
export function quantity(value: unknown): string {
 if (typeof value === 'number') { if (!Number.isSafeInteger(value) || value < 0) fail('invalid-response', 'Unsafe integer'); return String(value) }
 if (typeof value !== 'string' || !/^(?:[0-9]+|0x[0-9a-fA-F]+)$/.test(value)) fail('invalid-response', 'Invalid quantity')
 return BigInt(value).toString()
}
export function convertEvmCall(raw: unknown, source: string, chainId: number) {
 const tx = object(raw)
 closed(tx, ['from', 'to', 'chainId', 'data', 'value', 'gasLimit', 'gasPrice', 'maxFeePerGas', 'maxPriorityFeePerGas', 'type'])
 if (tx.type !== undefined && tx.type !== 2 && tx.type !== '0x2') fail('unsupported-format', 'Unsupported EVM envelope type')
 if (typeof tx.from !== 'string' || !sameAddress(tx.from, source, 'evm') || tx.chainId !== chainId) fail('identity-mismatch', 'EVM source or chain mismatch')
 if (typeof tx.to !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(tx.to) || typeof tx.data !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/.test(tx.data)) fail('unsupported-format', 'Invalid EVM call')
 return { to: tx.to, value: quantity(tx.value ?? '0'), data: tx.data }
}
function hex(bytes: Uint8Array) { return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('') }
export async function convertBitcoinPsbt(raw: string, chainGid: string, source: string) {
 let psbt: Psbt
 try { psbt = /^(?:[0-9a-fA-F]{2})+$/.test(raw) ? Psbt.fromHex(raw) : Psbt.fromBase64(raw) } catch { fail('unsupported-format', 'Invalid Bitcoin PSBT') }
 closed(psbt.data.globalMap as unknown as Record<string, unknown>, ['unsignedTx'])
 const script = await bitcoinAddressScript(source, chainGid)
 const inputs = psbt.txInputs.map((input, index) => {
  const data = psbt.data.inputs[index]!
  closed(data as unknown as Record<string, unknown>, ['witnessUtxo', 'nonWitnessUtxo', 'redeemScript', 'sighashType', 'bip32Derivation'])
  if (data.sighashType !== undefined && data.sighashType !== 1) fail('unsupported-format', 'Only SIGHASH_ALL is supported')
  const txid = hex(Uint8Array.from(input.hash).reverse())
  let prevout = data.witnessUtxo
  if (data.nonWitnessUtxo) {
   const tx = Transaction.fromBuffer(data.nonWitnessUtxo)
   if (tx.getId() !== txid || !tx.outs[input.index]) fail('identity-mismatch', 'PSBT previous transaction mismatch')
   const declared = tx.outs[input.index]!
   if (prevout && (prevout.value !== declared.value || hex(prevout.script) !== hex(declared.script))) fail('identity-mismatch', 'Conflicting PSBT prevouts')
   prevout = declared
  }
  if (!prevout || hex(prevout.script) !== script || !/^(?:0014[0-9a-f]{40}|a914[0-9a-f]{40}87)$/.test(script)) fail('unsupported-format', 'Unsupported or foreign PSBT input')
  if (script.startsWith('a914')) {
   if (!data.redeemScript || !/^0014[0-9a-f]{40}$/.test(hex(data.redeemScript))) fail('unsupported-format', 'Missing nested witness redeem script')
   if (`a914${hex(ripemd160(sha256(data.redeemScript)))}87` !== script) fail('identity-mismatch', 'PSBT redeem script mismatch')
  } else if (data.redeemScript) fail('unsupported-format', 'Unexpected redeem script')
  return { txid, vout: input.index, sequence: input.sequence ?? 0xffffffff, amount: prevout.value.toString(), script_pubkey: hex(prevout.script) }
 })
 for (const output of psbt.data.outputs) closed(output as unknown as Record<string, unknown>, ['bip32Derivation'])
 const parameters = { family: 'bitcoin', action: { kind: 'transaction', version: psbt.version, lock_time: psbt.locktime, inputs, outputs: psbt.txOutputs.map(output => ({ amount: output.value.toString(), script_pubkey: hex(output.script) })) } } satisfies BitcoinParameters
 const parsed = parseActionParameters(parameters)
 if (!parsed.ok || parsed.parameters.family !== 'bitcoin') fail('unsupported-format', 'Unsupported Bitcoin transaction')
 if (parameters.action.inputs.reduce((n, i) => n + BigInt(i.amount), 0n) < parameters.action.outputs.reduce((n, o) => n + BigInt(o.amount), 0n)) fail('invalid-response', 'Bitcoin outputs exceed declared inputs')
 return parameters
}
const base58check = createBase58check(sha256)
function tronAddress(value: string) {
 if (!/^41[0-9a-f]{40}$/i.test(value)) fail('unsupported-format', 'Invalid Tron address')
 return base58check.encode(hexToBytes(value))
}
/** Narrow TransactionRaw decoder. Re-encoding below rejects duplicate/default/unknown fields. */
function fields(raw: Uint8Array): Map<number, bigint | Uint8Array> {
 let offset = 0
 const result = new Map<number, bigint | Uint8Array>()
 function integer() { let n = 0n; for (let shift = 0n; shift < 70n; shift += 7n) { const b = raw[offset++]; if (b === undefined) fail('unsupported-format', 'Truncated Tron raw data'); n |= BigInt(b & 127) << shift; if (b < 128) return n }; return fail('unsupported-format', 'Invalid Tron varint') }
 while (offset < raw.length) { const tag = Number(integer()), key = tag >>> 3, wire = tag & 7; if (!key || result.has(key)) fail('unsupported-format', 'Duplicate Tron field'); if (wire === 0) result.set(key, integer()); else if (wire === 2) { const size = Number(integer()); if (!Number.isSafeInteger(size) || size < 0 || offset + size > raw.length) fail('unsupported-format', 'Truncated Tron field'); result.set(key, raw.subarray(offset, offset + size)); offset += size } else fail('unsupported-format', 'Unsupported Tron wire type') }
 return result
}
function bytes(map: Map<number, bigint | Uint8Array>, field: number): Uint8Array { const value = map.get(field); if (!(value instanceof Uint8Array)) fail('unsupported-format', 'Missing Tron bytes'); return value }
function number(map: Map<number, bigint | Uint8Array>, field: number): bigint { const value = map.get(field) ?? 0n; if (typeof value !== 'bigint') fail('unsupported-format', 'Invalid Tron integer'); return value }
export async function convertTronRaw(raw: unknown, source: string, chainId: number): Promise<TronParameters> {
 const tx = object(raw)
 closed(tx, ['from', 'to', 'chainId', 'data', 'value', 'gasLimit', 'customData'])
 if (tx.from !== undefined && tx.from !== source || tx.chainId !== undefined && tx.chainId !== chainId) fail('identity-mismatch', 'Tron source or chain mismatch')
 if (typeof tx.data !== 'string') fail('unsupported-format', 'Missing Tron TransactionRaw')
 let data: Uint8Array
 const encoded = tx.data.replace(/^0x/, '')
 if (/^(?:[0-9a-fA-F]{2})+$/.test(encoded)) data = Uint8Array.from(encoded.match(/../g)!, b => parseInt(b, 16))
 else { try { data = Uint8Array.from(atob(tx.data), c => c.charCodeAt(0)) } catch { fail('unsupported-format', 'Invalid Tron bytes') } }
 if (data.length > TRON_MAX_RAW_DATA_BYTES) fail('unsupported-format', 'Tron raw data exceeds limit')
 const rawFields = fields(data), contract = fields(bytes(rawFields, 11)), parameter = fields(bytes(contract, 2)), call = fields(bytes(parameter, 2))
 if (number(contract, 1) !== 31n || new TextDecoder().decode(bytes(parameter, 1)) !== 'type.googleapis.com/protocol.TriggerSmartContract') fail('unsupported-format', 'Only TriggerSmartContract is supported')
 const owner = tronAddress(hex(bytes(call, 1))), to = tronAddress(hex(bytes(call, 2)))
 if (owner !== source || tx.to !== undefined && tx.to !== to) fail('identity-mismatch', 'Tron owner or destination mismatch')
 const value = number(call, 3).toString(), fee = number(rawFields, 18).toString()
 if (tx.value !== undefined && quantity(tx.value) !== value || tx.gasLimit !== undefined && quantity(tx.gasLimit) !== fee) fail('identity-mismatch', 'Conflicting Tron amount or fee')
 const parameters = { family: 'tron', ref_block_bytes: hex(bytes(rawFields, 1)), ref_block_hash: hex(bytes(rawFields, 4)), timestamp_unix_ms: Number(number(rawFields, 14)), expiration_unix_ms: Number(number(rawFields, 8)), action: { kind: 'contract_call', to, value, data: `0x${call.has(4) ? hex(bytes(call, 4)) : ''}`, fee_limit: fee } } satisfies TronParameters
 if (await encodeTronRawData(source, parameters) !== hex(data)) fail('unsupported-format', 'Unsupported Tron permissions, attachments, fields or encoding')
 if (tx.customData !== undefined) {
  const custom = object(tx.customData); closed(custom, ['contractType', 'tronTransaction'])
  if (custom.contractType !== undefined && custom.contractType !== 'TriggerSmartContract') fail('unsupported-format', 'Unsupported Tron custom contract')
  if (custom.tronTransaction !== undefined) {
   const transaction = object(custom.tronTransaction); closed(transaction, ['raw_data', 'raw_data_hex', 'txID', 'visible'])
   if (transaction.raw_data_hex !== undefined && transaction.raw_data_hex !== hex(data)) fail('identity-mismatch', 'Conflicting Tron raw bytes')
   if (transaction.txID !== undefined && transaction.txID !== hex(sha256(data))) fail('identity-mismatch', 'Conflicting Tron transaction ID')
   if (transaction.raw_data !== undefined) {
    const r = object(transaction.raw_data); closed(r, ['ref_block_bytes', 'ref_block_hash', 'timestamp', 'expiration', 'fee_limit', 'contract'])
    if (r.ref_block_bytes !== parameters.ref_block_bytes || r.ref_block_hash !== parameters.ref_block_hash || quantity(r.timestamp) !== String(parameters.timestamp_unix_ms) || quantity(r.expiration) !== String(parameters.expiration_unix_ms) || quantity(r.fee_limit) !== fee || !Array.isArray(r.contract) || r.contract.length !== 1) fail('identity-mismatch', 'Conflicting Tron context')
    const c = object(r.contract[0]); closed(c, ['parameter', 'type']); const p = object(c.parameter); closed(p, ['value', 'type_url']); const v = object(p.value); closed(v, ['owner_address', 'contract_address', 'call_value', 'data'])
    const structuredOwner = transaction.visible === true ? v.owner_address : tronAddress(String(v.owner_address))
    const structuredContract = transaction.visible === true ? v.contract_address : tronAddress(String(v.contract_address))
    if (c.type !== 'TriggerSmartContract' || p.type_url !== 'type.googleapis.com/protocol.TriggerSmartContract' || structuredOwner !== owner || structuredContract !== to || quantity(v.call_value ?? 0) !== value || String(v.data).toLowerCase() !== parameters.action.data.slice(2)) fail('identity-mismatch', 'Conflicting Tron call')
   }
  }
 }
 return parameters
}
