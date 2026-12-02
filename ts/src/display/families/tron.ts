import { assetAmount, isDecimalInteger } from '../format.js'
import { fact, failure, record, success, text } from '../read.js'
import type { DisplayContext, DisplayFact, PresentationResult } from '../types.js'
const summaries: Readonly<Record<string, string>> = { transfer: 'trxTransfer', trc20_transfer: 'tronTokenTransfer', contract_call: 'opaqueContractCall', account_create: 'tronAccountCreate', stake: 'tronStake', delegate_resource: 'tronDelegate', undelegate_resource: 'tronUndelegate', unstake: 'tronUnstake', withdraw_unstaked: 'tronWithdraw' }
export function presentTron(view: Record<string, unknown>, kind: string, context: DisplayContext): PresentationResult {
  const a = record(view.action)
  if (!a) return failure()
  if (!Object.hasOwn(summaries, kind)) return failure('unsupported-action')
  if (a.kind !== kind) return failure('context-mismatch')
  if (!text(view.network) || !Number.isSafeInteger(view.expiration_unix_ms) || (view.expiration_unix_ms as number) < 0 || !Number.isSafeInteger(view.timestamp_unix_ms) || (view.timestamp_unix_ms as number) < 0 || typeof view.ref_block_bytes !== 'string' || !/^[0-9a-f]{4}$/.test(view.ref_block_bytes) || typeof view.ref_block_hash !== 'string' || !/^[0-9a-f]{16}$/.test(view.ref_block_hash)) return failure()
  const fields: DisplayFact[] = [], confirmation: { recipient?: DisplayFact; amount?: DisplayFact } = {}, warnings = []
  const recipient = (label: string) => { if (!text(a.to)) return false; const row = fact(label, a.to, true); fields.push(row); confirmation.recipient = row; return true }
  const amount = (label: string, token?: string) => {
    if (!isDecimalInteger(a.amount)) return false
    const maximum = token === undefined ? (1n << 63n) - 1n : (1n << 256n) - 1n
    if (a.amount.length > maximum.toString().length || BigInt(a.amount) > maximum || (kind !== 'transfer' && BigInt(a.amount) === 0n)) return false
    const row = fact(label, assetAmount(a.amount, context, token)); fields.push(row); confirmation.amount = row; return true
  }
  const resource = () => {
    if (a.resource !== 'energy' && a.resource !== 'bandwidth') return false
    fields.push({ ...fact('tronResource', a.resource), valueKey: a.resource === 'energy' ? 'signing:tronEnergy' : 'signing:tronBandwidth' })
    return true
  }
  switch (kind) {
    case 'transfer': if (!recipient('recipient') || !amount('amount')) return failure(); break
    case 'contract_call':
      if (!text(a.to) || !isDecimalInteger(a.value) || BigInt(a.value) > 9223372036854775807n || typeof a.data !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/.test(a.data)) return failure()
      fields.push(fact('callTarget', a.to, true), fact('attachedNativeValue', assetAmount(a.value, context)), fact('calldata', a.data, true))
      warnings.push({ key: 'signing:opaqueContractCall' }, { key: 'signing:attachedValueNotTotalExposure' })
      break
    case 'trc20_transfer':
      if (!text(a.token) || !recipient('recipient') || !amount('amount', a.token)) return failure()
      fields.unshift(fact('tronTokenContract', a.token, true))
      if (!context.assets[`${context.chainGid}:${a.token}`]) warnings.push({ key: 'signing:tronUnknownToken' })
      break
    case 'account_create': if (!recipient('tronAccountToActivate')) return failure(); break
    case 'stake': if (!resource() || !amount('tronStakedAmount')) return failure(); break
    case 'unstake': if (!resource() || !amount('tronUnstakedAmount')) return failure(); break
    case 'delegate_resource': if (!recipient('tronResourceRecipient') || !resource() || !amount('tronBackingStake')) return failure(); break
    case 'undelegate_resource': if (!recipient('tronRecallFrom') || !resource() || !amount('tronBackingStake')) return failure(); break
    case 'withdraw_unstaked': fields.push({ ...fact('tronWithdrawal', 'withdraw-all-matured'), valueKey: 'signing:tronWithdrawAllMatured' }); break
  }
  if (kind === 'transfer' || kind === 'trc20_transfer' || kind === 'contract_call') {
    if (!isDecimalInteger(a.fee_limit)) return failure()
    if (kind !== 'transfer' && (BigInt(a.fee_limit) === 0n || BigInt(a.fee_limit) > 9223372036854775807n)) return failure()
    fields.push(fact('feeLimit', assetAmount(a.fee_limit, context)))
  }
  fields.push(fact('expiresOnTheNetwork', String(view.expiration_unix_ms)), fact('network', view.network))
  return success({ stage: 'core-view', family: 'tron', kind, summaryKey: `signing:${summaries[kind]}`, groups: [{ label: 'signing:action', fields }, { label: 'signing:transactionReference', fields: [fact('refBlockBytes', view.ref_block_bytes, true), fact('refBlockHash', view.ref_block_hash, true), fact('timestamp', String(view.timestamp_unix_ms)), fact('expiration', String(view.expiration_unix_ms))] }], confirmation, warnings })
}
