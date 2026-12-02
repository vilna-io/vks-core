import { feeRateReading, isDecimalInteger, isVoutInRange, rawAndHuman } from '../format.js'
import { fact, failure, record, success, text } from '../read.js'
import type { DisplayContext, DisplayGroup, DisplayWarning, PresentationResult } from '../types.js'
export function presentBitcoin(view: Record<string, unknown>, kind: string, context: DisplayContext): PresentationResult {
 if (kind !== 'transfer' && kind !== 'transaction') return failure('unsupported-action')
 const action = record(view.action)
 if (!action || action.kind !== kind) return failure('context-mismatch')
 if (!text(view.network) || !Array.isArray(action.inputs) || !action.inputs.length || !Array.isArray(action.outputs) || !action.outputs.length || !isDecimalInteger(action.fee) || typeof action.vsize !== 'number' || typeof action.version !== 'number' || !Number.isInteger(action.version) || action.version < -2147483648 || action.version > 2147483647 || typeof action.lock_time !== 'number' || !isVoutInRange(action.lock_time)) return failure()
 const rate = feeRateReading(action.fee, action.vsize)
 if (!rate) return failure()
 const groups: DisplayGroup[] = [{ label: 'signing:action', fields: [fact('version', String(action.version)), fact('lockTime', String(action.lock_time))] }]
 const warnings: DisplayWarning[] = [{ key: 'signing:bitcoinInputAmountsNotNetworkVerified' }]
 for (const raw of action.inputs) {
  const input = record(raw)
  if (!input || !text(input.txid) || !/^[0-9a-f]{64}$/.test(input.txid) || typeof input.vout !== 'number' || !isVoutInRange(input.vout) || !isDecimalInteger(input.amount) || !text(input.script_pubkey) || typeof input.sequence !== 'number' || !isVoutInRange(input.sequence)) return failure()
  groups.push({ label: 'signing:inputs', fields: [fact('output', `${input.txid}:${input.vout}`, true), fact('amount', rawAndHuman(input.amount, 8, 'BTC', 'sat')), fact('script', input.script_pubkey, true), fact('sequence', String(input.sequence))] })
 }
 for (const raw of action.outputs) {
  const output = record(raw)
  if (!output || (output.address !== null && !text(output.address)) || !isDecimalInteger(output.amount) || typeof output.script_pubkey !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(output.script_pubkey)) return failure()
  groups.push({ label: context.sourceAddress !== undefined && output.address === context.sourceAddress ? 'signing:ownAccountOutput' : 'signing:outputs', fields: [...(output.address === null ? [] : [fact('address', output.address, true)]), fact('amount', rawAndHuman(output.amount, 8, 'BTC', 'sat')), fact('script', output.script_pubkey, true)] })
 }
 if (rate.aboveThreshold) warnings.push({ key: 'signing:feeRateAbove', values: { threshold: '100' } })
 groups.push({ label: 'signing:fee', fields: [fact('fee', `${rawAndHuman(action.fee, 8, 'BTC', 'sat')}, ${rate.text} sat/vB`), fact('virtualSize', String(action.vsize)), fact('network', view.network)] })
 return success({ stage: 'core-view', family: 'bitcoin', kind, summaryKey: kind === 'transfer' ? 'signing:btcTransfer' : 'signing:btcTransaction', groups, confirmation: {}, warnings })
}
