import type { ActionParameters } from '../contracts/models.js'
import type { Frozen } from '../contracts/preparation.js'
import { bitcoinTransactionFacts } from '../internal/bitcoin-policy.js'
import { readActionParameters } from '../contracts/parameters.js'
import { assetAmount, feeRateReading, isDecimalInteger, rawAndHuman } from './format.js'
import { fact, failure, record, success, text } from './read.js'
import type { DisplayContext, DisplayFact, DisplayGroup, DisplayWarning, PreparedPresentationInput, PresentationResult } from './types.js'
const summaries: Readonly<Record<string, string>> = { transfer: 'transfer', erc20_transfer: 'tokenTransfer', erc20_approve: 'tokenSpendingApproval', contract_call: 'opaqueContractCall', transaction: 'btcTransaction', delegation: 'delegationRevocation', sponsor_envelope: 'sponsorEnvelopePayingForAnotherOperation', sponsor_delegation: 'delegationRevocationEnvelope', trc20_transfer: 'tronTokenTransfer', account_create: 'tronAccountCreate', stake: 'tronStake', unstake: 'tronUnstake', delegate_resource: 'tronDelegate', undelegate_resource: 'tronUndelegate', withdraw_unstaked: 'tronWithdraw' }
/** Present complete parameters without preparation, IO or invented observations. */
export function presentParameters(input: Frozen<ActionParameters>, context: DisplayContext): PresentationResult {
 const parameters = readActionParameters(input)
 if (!parameters) return failure()
 const family = parameters.family, action = parameters.action
 const prefix = family === 'evm' ? 'eip155:' : family === 'bitcoin' ? 'bip122:' : 'tron:'
 if (!context.chainGid.startsWith(prefix)) return failure('context-mismatch')
 const a = record(action)!
 if (!text(a.kind) || !Object.hasOwn(summaries, a.kind)) return failure('unsupported-action')
 const fields: DisplayFact[] = [fact('network', context.chainGid)], groups: DisplayGroup[] = [], warnings: DisplayWarning[] = []
 const confirmation: { amount?: DisplayFact; recipient?: DisplayFact } = {}
 if (context.sourceAddress !== undefined) fields.push(fact('source', context.sourceAddress, true))
 const token = typeof a.token === 'string' ? a.token : undefined
 const amount = (value: string) => family === 'bitcoin' ? rawAndHuman(value, 8, 'BTC', 'sat') : assetAmount(value, context, token)
 if (token) {
  fields.push(fact('token', token, true))
  if (!context.assets[`${context.chainGid}:${family === 'evm' ? token.toLowerCase() : token}`]) warnings.push({ key: family === 'tron' ? 'signing:tronUnknownToken' : 'signing:unknownTokenShowingItsAddressAndRawAmount' })
 }
 if (a.kind === 'contract_call') {
  if (!text(a.to) || !isDecimalInteger(a.value) || typeof a.data !== 'string') return failure()
  fields.push(fact('callTarget', a.to, true), fact('attachedNativeValue', assetAmount(a.value, context)), fact('calldata', a.data, true))
  warnings.push({ key: 'signing:opaqueContractCall' }, { key: 'signing:attachedValueNotTotalExposure' })
 } else {
  const to = a.kind === 'erc20_approve' ? a.spender : a.to
  const label = a.kind === 'erc20_approve' ? 'approvedSpender' : a.kind === 'account_create' ? 'tronAccountToActivate' : a.kind === 'delegate_resource' ? 'tronResourceRecipient' : a.kind === 'undelegate_resource' ? 'tronRecallFrom' : a.kind.startsWith('sponsor_') ? 'payingForAccountOperation' : 'recipient'
  if (to !== undefined) {
   if (!text(to)) return failure()
   const row = fact(label, to, true); fields.push(row)
   if (!a.kind.startsWith('sponsor_')) confirmation.recipient = row
  }
  if (a.amount !== undefined) {
   if (!isDecimalInteger(a.amount)) return failure()
   const label = a.kind === 'erc20_approve' ? 'allowance' : a.kind === 'stake' ? 'tronStakedAmount' : a.kind === 'unstake' ? 'tronUnstakedAmount' : a.kind === 'delegate_resource' || a.kind === 'undelegate_resource' ? 'tronBackingStake' : 'amount'
   const row = fact(label, amount(a.amount)); fields.push(row); confirmation.amount = row
   if (a.kind === 'erc20_approve' && BigInt(a.amount) >= 2n ** 255n) warnings.push({ key: 'signing:unlimitedAllowance' })
  }
 }
 if (a.resource !== undefined) fields.push(fact('tronResource', String(a.resource)))
 if (a.kind === 'withdraw_unstaked') fields.push({ ...fact('tronWithdrawal', 'withdraw-all-matured'), valueKey: 'signing:tronWithdrawAllMatured' })
 if (a.kind === 'delegation' && isDecimalInteger(a.account_nonce)) fields.push(fact('accountNonce', a.account_nonce))
 groups.push({ label: 'signing:action', fields })
 const payment = record(a.payment)
 if (payment) {
  const rows: DisplayFact[] = []
  if (payment.mode === 'self') {
   if (context.sourceAddress !== undefined) rows.push(fact('feePaidBy', context.sourceAddress, true))
   for (const [key, label] of [['nonce', 'nonce'], ['gas_limit', 'gasLimit'], ['max_fee_per_gas', 'maxFeePerGas'], ['max_priority_fee_per_gas', 'maxPriorityFeePerGas']] as const) {
    if (!isDecimalInteger(payment[key])) return failure()
    rows.push(fact(label, key.includes('fee') ? assetAmount(payment[key], context) : payment[key]))
   }
  } else if (payment.mode === 'sponsored') {
   if (!text(payment.sponsor) || !isDecimalInteger(payment.delegate_nonce)) return failure()
   rows.push(fact('feePaidBy', payment.sponsor, true), fact('delegateNonce', payment.delegate_nonce))
   warnings.push({ key: 'preparation:evm-payer-stage' })
   const auth = record(payment.authorization)
   if (auth && text(auth.delegate) && isDecimalInteger(auth.account_nonce)) groups.push({ label: 'signing:delegation', fields: [fact('delegate', auth.delegate, true), fact('accountNonce', auth.account_nonce)] })
  } else return failure()
  groups.push({ label: 'signing:feePayment', fields: rows })
 }
 if (family === 'bitcoin' && parameters.family === 'bitcoin') {
  for (const coin of parameters.action.inputs) groups.push({ label: 'signing:inputs', fields: [fact('output', `${coin.txid}:${coin.vout}`, true), fact('amount', rawAndHuman(coin.amount, 8, 'BTC', 'sat')), fact('script', coin.script_pubkey, true), ...('sequence' in coin ? [fact('sequence', String(coin.sequence))] : [])] })
  if (parameters.action.kind === 'transaction') {
   fields.push(fact('version', String(parameters.action.version)), fact('lockTime', String(parameters.action.lock_time)))
   for (const output of parameters.action.outputs) groups.push({ label: 'signing:outputs', fields: [fact('amount', rawAndHuman(output.amount, 8, 'BTC', 'sat')), fact('script', output.script_pubkey, true)] })
   try {
    const metrics = bitcoinTransactionFacts(parameters.action)
    groups.push({ label: 'signing:fee', fields: [fact('fee', rawAndHuman(metrics.feeBase, 8, 'BTC', 'sat')), fact('virtualSize', String(metrics.virtualSize))] })
   } catch { return failure() }
  } else if (BigInt(parameters.action.change ?? '0') > 0n) {
   groups.push({ label: 'signing:change', fields: [...(context.sourceAddress ? [fact('address', context.sourceAddress, true)] : []), fact('amount', rawAndHuman(parameters.action.change!, 8, 'BTC', 'sat'))] })
  }
  warnings.push({ key: 'signing:bitcoinInputAmountsNotNetworkVerified' })
 }
 if (parameters.family === 'tron') {
  groups.push({ label: 'signing:transactionReference', fields: [fact('refBlockBytes', parameters.ref_block_bytes, true), fact('refBlockHash', parameters.ref_block_hash, true), fact('timestamp', String(parameters.timestamp_unix_ms)), fact('expiration', String(parameters.expiration_unix_ms))] })
  if ('fee_limit' in parameters.action) groups.push({ label: 'signing:fee', fields: [fact('feeLimit', assetAmount(parameters.action.fee_limit, context))] })
  if (a.kind === 'unstake') warnings.push({ key: 'preparation:tron-unstake-delay' }, { key: 'preparation:tron-unstake-may-reduce-votes' })
  if (a.kind === 'delegate_resource') warnings.push({ key: 'preparation:tron-resource-delegation' })
 }
 if (a.kind === 'erc20_approve') warnings.push({ key: 'preparation:evm-allowance-effect' })
 const summary = family === 'bitcoin' && a.kind === 'transfer' ? 'btcTransfer' : family === 'tron' && a.kind === 'transfer' ? 'trxTransfer' : summaries[a.kind]
 return success({ stage: 'parameters', family, kind: a.kind, summaryKey: `signing:${summary}`, groups, confirmation, warnings })
}
/** Observations supplement presentation; they do not modify signed parameters. */
export function presentPrepared(input: PreparedPresentationInput, context: DisplayContext): PresentationResult {
 const sameSource = context.sourceAddress === undefined || (input.family === 'evm' ? input.sourceAddress.toLowerCase() === context.sourceAddress.toLowerCase() : input.sourceAddress === context.sourceAddress)
 if (input.chainGid !== context.chainGid || !sameSource) return failure('context-mismatch')
 const base = presentParameters(input.parameters, { ...context, sourceAddress: input.sourceAddress })
 if (!base.ok) return base
 const groups = [...base.presentation.groups], warnings = [...base.presentation.warnings]
 if (input.family === 'evm' && input.observations) {
  const observed = input.observations
  if (observed.maximumFeeBase !== undefined) groups.push({ label: 'signing:fee', fields: [fact('maximumFee', assetAmount(observed.maximumFeeBase, context))] })
  if (observed.gas?.estimateFailure) warnings.push({ key: 'preparation:gas-estimate-failed', values: { reason: observed.gas.estimateFailure } })
  if (observed.gas?.source === 'manual') warnings.push({ key: 'preparation:manual-gas-limit' })
 }
 if (input.family === 'bitcoin' && input.observations) {
  const observed = input.observations, rate = feeRateReading(observed.feeBase, observed.virtualSize)
  if (!rate) return failure()
  groups.push({ label: 'signing:fee', fields: [fact('fee', `${rawAndHuman(observed.feeBase, 8, 'BTC', 'sat')}, ${rate.text} sat/vB`)] })
  if (rate.aboveThreshold) warnings.push({ key: 'signing:feeRateAbove', values: { threshold: '100' } })
  warnings.push({ key: 'preparation:bitcoin-confirmations-unknown' })
 }
 if (input.family === 'tron') {
  groups.push({ label: 'signing:fee', fields: [fact('estimatedFee', assetAmount(input.fee.estimatedFeeBase, context)), fact('bandwidthReserve', assetAmount(input.fee.reserveBase, context))] })
  warnings.push({ key: 'preparation:tron-bandwidth-reserve-not-cap' })
  if (input.evidence === 'tron-native' && input.fee.activation) warnings.push({ key: 'preparation:tron-account-activation' })
  if (input.evidence === 'tron-action') {
   const evidence = record(input.observations.action)!, rows: DisplayFact[] = []
   if (evidence.kind !== input.parameters.action.kind) return failure()
   for (const key of ['maturedSun', 'availableSlots', 'unfreezeDelayMs', 'delegableSun', 'availableSun'] as const) {
    const value = evidence[key]
    if (value !== undefined) { if (!isDecimalInteger(value)) return failure(); rows.push(fact(key, key.endsWith('Sun') ? assetAmount(value, context) : value)) }
   }
   if (evidence.kind === 'account_create') rows.push(fact('receiverActive', String(evidence.receiverActive)))
   if (rows.length) groups.push({ label: 'preparation:observations', fields: rows })
   if (input.observations.action.kind === 'undelegate_resource') for (const row of input.observations.action.rows) groups.push({ label: 'preparation:delegation-row', fields: [fact('tronResourceRecipient', row.to, true), ...(['energySun', 'bandwidthSun', 'energyExpiryMs', 'bandwidthExpiryMs'] as const).map(key => fact(key, key.endsWith('Sun') ? assetAmount(row[key], context) : row[key]))] })
   if (input.parameters.action.kind === 'trc20_transfer' || input.parameters.action.kind === 'contract_call') {
    const feeRows: DisplayFact[] = []
    for (const key of ['energyEstimate', 'energyBudget'] as const) { const value = input.fee[key]; if (value !== undefined) feeRows.push(fact(key, value)) }
    if (feeRows.length) groups.push({ label: 'preparation:observations', fields: feeRows })
    warnings.push({ key: 'preparation:tron-energy-fee-limit' })
   }
   if (input.parameters.action.kind === 'withdraw_unstaked') warnings.push({ key: 'preparation:tron-withdraw-all-matured' })
  }
 }
 return success({ ...base.presentation, stage: 'prepared', groups, warnings })
}
