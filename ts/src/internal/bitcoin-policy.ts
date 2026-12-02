import type { BitcoinParameters } from '../contracts/models.js'
import type { Frozen } from '../contracts/preparation.js'
import { ActionPreparationError } from '../contracts/preparation.js'
export interface BitcoinTransactionFacts { readonly inputSum: string; readonly feeBase: string; readonly virtualSize: number }
const compactSize = (size: number) => size < 253 ? 1 : size <= 65535 ? 3 : 5
/** Matches btcd txscript/v2 v2.0.1 IsUnspendable: OP_RETURN, oversized,
 * or structurally unparsable scripts. This does not execute or interpret scripts. */
function unspendable(script: string) {
 const length = script.length / 2
 if (length > 10000 || script.startsWith('6a')) return true
 let offset = 0
 while (offset < length) {
  const opcode = parseInt(script.slice(offset * 2, offset * 2 + 2), 16)
  offset++
  let pushed = opcode <= 75 ? opcode : 0
  const sizeBytes = opcode === 76 ? 1 : opcode === 77 ? 2 : opcode === 78 ? 4 : 0
  if (sizeBytes) {
   if (offset + sizeBytes > length) return true
   pushed = 0
   for (let i = 0; i < sizeBytes; i++) pushed += parseInt(script.slice((offset + i) * 2, (offset + i) * 2 + 2), 16) * 2 ** (8 * i)
   offset += sizeBytes
  }
  if (offset + pushed > length) return true
  offset += pushed
 }
 return false
}
/** Pure ordered transaction fee/size policy shared with Core; no coin selection. */
export function bitcoinTransactionFacts(action: Frozen<Extract<BitcoinParameters['action'], { kind: 'transaction' }>>): BitcoinTransactionFacts {
 const fail = (): never => { throw new ActionPreparationError('invalid-input', { reason: 'invalid-value', path: ['action'] }) }
 if (!action.inputs.length || action.inputs.length > 500 || !action.outputs.length) fail()
 let inputSum = 0n, outputSum = 0n
 let weight = (8 + compactSize(action.inputs.length) + compactSize(action.outputs.length)) * 4 + 2
 const seen = new Set<string>()
 for (const input of action.inputs) {
  const key = `${input.txid}:${input.vout}`
  if (seen.has(key) || !/^[0-9]+$/.test(input.amount) || BigInt(input.amount) <= 0n || BigInt(input.amount) > (1n << 63n) - 1n) fail()
  seen.add(key)
  inputSum += BigInt(input.amount)
  if (inputSum > (1n << 64n) - 1n) fail()
  if (/^0014[0-9a-f]{40}$/.test(input.script_pubkey)) weight += 272
  else if (/^a914[0-9a-f]{40}87$/.test(input.script_pubkey)) weight += 364
  else throw new ActionPreparationError('unsupported', { reason: 'unsupported-format' })
 }
 for (const output of action.outputs) {
  if (!/^[0-9]+$/.test(output.amount) || BigInt(output.amount) > (1n << 63n) - 1n || !/^(?:[0-9a-f]{2})*$/.test(output.script_pubkey)) fail()
  const amount = BigInt(output.amount), length = output.script_pubkey.length / 2
  const bytes = 8 + compactSize(length) + length
  outputSum += amount
  if (outputSum > (1n << 64n) - 1n) fail()
  weight += bytes * 4
  if (!unspendable(output.script_pubkey)) {
   const version = parseInt(output.script_pubkey.slice(0, 2), 16), programLength = parseInt(output.script_pubkey.slice(2, 4), 16)
   const witness = length >= 4 && length <= 42 && (version === 0 || (version >= 81 && version <= 96)) && programLength >= 2 && programLength <= 40 && programLength + 2 === length
   if (amount < BigInt(3 * (bytes + 41 + (witness ? 26 : 107)))) fail()
  }
 }
 const virtualSize = Math.ceil(weight / 4), fee = inputSum - outputSum
 if (virtualSize > 100000 || fee <= 0n || fee < BigInt(virtualSize)) fail()
 return Object.freeze({ inputSum: inputSum.toString(), feeBase: fee.toString(), virtualSize })
}
