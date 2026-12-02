import { assetAmount, isDecimalInteger } from '../format.js'
import { fact, failure, record, success, text } from '../read.js'
import type { DisplayContext, DisplayFact, DisplayGroup, DisplayWarning, PresentationResult } from '../types.js'
const summaries: Readonly<Record<string, string>> = { transfer: 'transfer', erc20_transfer: 'tokenTransfer', erc20_approve: 'tokenSpendingApproval', contract_call: 'opaqueContractCall', delegation: 'delegationRevocation', sponsor_envelope: 'sponsorEnvelopePayingForAnotherOperation', sponsor_delegation: 'delegationRevocationEnvelope' }
export function presentEvm(view: Record<string, unknown>, kind: string, context: DisplayContext): PresentationResult {
  const a = record(view.action)
  if (!a) return failure()
  if (!Object.hasOwn(summaries, kind)) return failure('unsupported-action')
  if (a.kind !== kind) return failure('context-mismatch')
  const e = record(a.event)
  if (!e || !isDecimalInteger(a.chain_id)) return failure()
  if (`eip155:${BigInt(a.chain_id)}` !== context.chainGid) return failure('context-mismatch')
  const fields: DisplayFact[] = [fact('action', kind), fact('chainId', a.chain_id)], groups: DisplayGroup[] = [], warnings: DisplayWarning[] = []
  const confirmation: { amount?: DisplayFact; recipient?: DisplayFact } = {}
  const recipient = (key: string, label: string) => { if (!text(e[key])) return false; const row = fact(label, e[key], true); fields.push(row); confirmation.recipient = row; return true }
  const amount = (key: string, label: string, token?: string) => { if (!isDecimalInteger(e[key])) return false; const row = fact(label, assetAmount(e[key], context, token)); fields.push(row); confirmation.amount = row; return true }
  switch (kind) {
    case 'transfer': if (!recipient('to', 'recipient') || !amount('value', 'amount')) return failure(); break
    case 'contract_call':
      if (!text(e.to) || !isDecimalInteger(e.value) || typeof e.data !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/.test(e.data)) return failure()
      fields.push(fact('callTarget', e.to, true), fact('attachedNativeValue', assetAmount(e.value, context)), fact('calldata', e.data, true))
      warnings.push({ key: 'signing:opaqueContractCall' }, { key: 'signing:attachedValueNotTotalExposure' })
      break
    case 'erc20_transfer': case 'erc20_approve': {
      if (!text(e.token) || !recipient(kind === 'erc20_approve' ? 'spender' : 'to', kind === 'erc20_approve' ? 'approvedSpender' : 'recipient') || !amount('amount', kind === 'erc20_approve' ? 'allowance' : 'amount', e.token)) return failure()
      fields.unshift(fact('token', e.token, true))
      if (!context.assets[`${context.chainGid}:${e.token.toLowerCase()}`]) warnings.push({ key: 'signing:unknownTokenShowingItsAddressAndRawAmount' })
      if (kind === 'erc20_approve' && BigInt(e.amount as string) >= 2n ** 255n) warnings.push({ key: 'signing:unlimitedAllowance' })
      break
    }
    case 'delegation':
      if (!isDecimalInteger(e.account_nonce)) return failure()
      fields.push({ ...fact('meaning', 'delegation-revocation'), valueKey: 'signing:delegationRevocation' }, fact('accountNonce', e.account_nonce)); break
    case 'sponsor_envelope': case 'sponsor_delegation':
      // Core intentionally exposes no carried-action semantics. The sponsor authorizes funding only.
      if (!text(e.to)) return failure()
      fields.unshift(fact(kind === 'sponsor_envelope' ? 'payingForAccountOperation' : 'revocationEnvelopeFor', e.to, true))
      break
  }
  groups.push({ label: 'signing:action', fields })
  function authorization(raw: unknown): boolean {
    const tuple = record(raw)
    if (!tuple || !isDecimalInteger(tuple.chain_id) || !text(tuple.delegate) || !isDecimalInteger(tuple.nonce) || (tuple.y_parity !== 0 && tuple.y_parity !== 1) || !text(tuple.r) || !text(tuple.s)) return false
    groups.push({ label: 'signing:authorizationTuple', fields: [fact('chainId', tuple.chain_id), fact('delegate', tuple.delegate, true), fact('nonce', tuple.nonce), fact('y_parity', String(tuple.y_parity)), fact('r', tuple.r, true), fact('s', tuple.s, true)] })
    return true
  }
  if (e.authorization !== null && e.authorization !== undefined && !authorization(e.authorization)) return failure()
  if (kind === 'sponsor_delegation' && e.authorization == null) return failure()
  if (a.payment === null && kind !== 'delegation') return failure()
  if (kind === 'delegation' && (a.payment !== null || a.built !== null)) return failure()
  if (a.payment !== null) {
    const p = record(a.payment)
    if (!p) return failure()
    const rows: DisplayFact[] = []
    if (p.mode === 'self') {
      if (a.built === null) return failure()
      for (const [key, label] of [['nonce', 'nonce'], ['gas_limit', 'gasLimit'], ['max_fee_per_gas', 'maxFeePerGas'], ['max_priority_fee_per_gas', 'maxPriorityFeePerGas']] as const) {
        if (!isDecimalInteger(p[key])) return failure()
        rows.push(fact(label, key.includes('fee') ? assetAmount(p[key], context) : p[key]))
      }
    } else if (p.mode === 'sponsored') {
      if (a.built !== null) return failure()
      if (!text(p.sponsor) || !isDecimalInteger(p.delegate_nonce)) return failure()
      rows.push(fact('feePaidBy', p.sponsor, true), fact('delegateNonce', p.delegate_nonce))
      if (p.authorization !== null) {
        const hint = record(p.authorization)
        if (!hint || !text(hint.delegate) || !isDecimalInteger(hint.account_nonce)) return failure()
        groups.push({ label: 'signing:delegation', fields: [fact('delegate', hint.delegate, true), fact('accountNonce', hint.account_nonce)] })
      }
    } else return failure()
    groups.push({ label: 'signing:feePayment', fields: rows })
  }
  if (a.built !== null) {
    const b = record(a.built)
    if (!b || (b.type !== 2 && b.type !== 4) || !text(b.to) || !text(b.calldata) || !Array.isArray(b.authorization_list)) return failure()
    const rows: DisplayFact[] = [fact('type', String(b.type)), fact('recipient', b.to, true), fact('calldata', b.calldata, true)]
    for (const [key, label] of [['value', 'amount'], ['nonce', 'nonce'], ['gas_limit', 'gasLimit'], ['max_fee_per_gas', 'maxFeePerGas'], ['max_priority_fee_per_gas', 'maxPriorityFeePerGas']] as const) {
      if (!isDecimalInteger(b[key])) return failure()
      rows.push(fact(label, key === 'value' || key.includes('fee') ? assetAmount(b[key], context) : b[key]))
    }
    const ceiling = (BigInt(b.gas_limit as string) * BigInt(b.max_fee_per_gas as string)).toString()
    fields.unshift(fact('maximumFee', assetAmount(ceiling, context)))
    groups.push({ label: 'signing:builtTransaction', fields: rows })
    for (const tuple of b.authorization_list) if (!authorization(tuple)) return failure()
  } else if (kind === 'sponsor_envelope' || kind === 'sponsor_delegation') return failure()
  return success({ stage: 'core-view', family: 'evm', kind, summaryKey: `signing:${summaries[kind]}`, groups, confirmation, warnings })
}
