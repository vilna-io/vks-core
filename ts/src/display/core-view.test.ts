import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { presentCoreView } from './core-view.js'
import type { ActionPresentation, DisplayContext } from './types.js'
function fixture(family: string, file = 'view') { return JSON.parse(readFileSync(new URL(`../../../chain/${family}/testdata/vectors/${file}.json`, import.meta.url), 'utf8')).body }
const context: DisplayContext = { chainGid: 'eip155:11155111', assets: { 'eip155:11155111:native': { symbol: 'ETH', decimals: 18, rawUnit: 'wei' } } }
function presentation(view: unknown, kind: string, ctx = context): ActionPresentation {
  const result = presentCoreView({ kind, view }, ctx)
  if (!result.ok) throw new Error(result.error.code)
  return result.presentation
}
describe('Core View structural display boundary', () => {
  it.each(['view', 'view_sponsored', 'view_delegation', 'view_envelope', 'view_sponsor_delegation'])('reads canonical Core EVM fixture %s', name => {
    const view = fixture('evm', name)
    expect(presentation(view, view.action.kind).stage).toBe('core-view')
  })
  it('rejects a payment-bearing action without its payer facts', () => {
    const view = fixture('evm', 'view_sponsored')
    view.action.payment = null
    expect(presentCoreView({ kind: 'transfer', view }, context)).toEqual({ ok: false, error: { code: 'invalid-data' } })
  })
  it('rejects a self-paid action without its built transaction', () => {
    const view = fixture('evm')
    view.action.built = null
    expect(presentCoreView({ kind: view.action.kind, view }, context)).toEqual({ ok: false, error: { code: 'invalid-data' } })
  })
  it('rejects a sponsored ingredient carrying a built transaction', () => {
    const view = fixture('evm', 'view_sponsored')
    view.action.built = fixture('evm').action.built
    expect(presentCoreView({ kind: 'transfer', view }, context)).toEqual({ ok: false, error: { code: 'invalid-data' } })
  })
  it('distinguishes exact zero allowance and spender from a transfer', () => {
    const view = fixture('evm')
    view.action.kind = 'erc20_approve'
    view.action.event = { token: view.action.event.token, spender: 'spender', amount: '0' }
    const result = presentation(view, 'erc20_approve')
    expect(result.confirmation.recipient).toMatchObject({ label: 'signing:approvedSpender', value: 'spender' })
    expect(result.confirmation.amount).toMatchObject({ label: 'signing:allowance', value: '0' })
    expect(result.warnings).not.toContainEqual({ key: 'signing:unlimitedAllowance' })
  })
  it('shows sponsor funding and gas but never invents inner business facts', () => {
    const view = fixture('evm', 'view_envelope')
    view.action.event.inner = { kind: 'erc20_approve', event: { spender: 'untrusted', amount: (2n ** 256n - 1n).toString(), token: 'untrusted' } }
    const result = presentation(view, 'sponsor_envelope')
    expect(result.confirmation).toEqual({})
    expect(result.warnings).toEqual([])
    expect(JSON.stringify(result)).not.toContain('untrusted')
    expect(result.groups[0]?.fields[0]?.label).toBe('signing:maximumFee')
  })
  it('does not let context change native chain facts', () => {
    const view = fixture('evm', 'view_sponsored')
    expect(presentCoreView({ kind: 'transfer', view }, { ...context, chainGid: 'eip155:137' })).toEqual({ ok: false, error: { code: 'context-mismatch' } })
  })
  it.each(['0', '9223372036854775808'])('rejects a TRC20 energy fee limit outside positive int64: %s', fee_limit => {
    const view = fixture('tron')
    view.action = { kind: 'trc20_transfer', token: 'token', to: 'recipient', amount: '1', fee_limit }
    expect(presentCoreView({ kind: 'trc20_transfer', view }, { chainGid: 'tron:3448148188', assets: {} })).toEqual({ ok: false, error: { code: 'invalid-data' } })
  })
  it.each([
    { kind: 'transfer', to: 'recipient', amount: '123', fee_limit: '0' },
    { kind: 'trc20_transfer', token: 'token', to: 'recipient', amount: '123', fee_limit: '100' },
    { kind: 'account_create', to: 'recipient' },
    { kind: 'stake', resource: 'energy', amount: '123' },
    { kind: 'unstake', resource: 'bandwidth', amount: '123' },
    { kind: 'delegate_resource', to: 'beneficiary', resource: 'energy', amount: '123' },
    { kind: 'undelegate_resource', to: 'beneficiary', resource: 'bandwidth', amount: '123' },
    { kind: 'withdraw_unstaked' },
  ])('reads Tron $kind without inventing absent fields', action => {
    const view = fixture('tron')
    view.action = action
    const result = presentation(view, action.kind, { chainGid: 'tron:3448148188', assets: {} })
    expect(result.kind).toBe(action.kind)
    if (action.kind === 'withdraw_unstaked') expect(result.confirmation).toEqual({})
    if (action.kind === 'delegate_resource') expect(result.confirmation.recipient?.label).toBe('signing:tronResourceRecipient')
    if (action.kind === 'undelegate_resource') expect(result.confirmation.recipient?.label).toBe('signing:tronRecallFrom')
    if ('resource' in action) expect(result.groups[0]?.fields.find(field => field.label === 'signing:tronResource')).toMatchObject({
      value: action.resource,
      valueKey: action.resource === 'energy' ? 'signing:tronEnergy' : 'signing:tronBandwidth',
    })
  })
  it('ignores unsigned withdrawal extras', () => {
    const view = fixture('tron')
    view.action = { kind: 'withdraw_unstaked', to: { invalid: true }, amount: '999' }
    expect(presentation(view, 'withdraw_unstaked', { chainGid: 'tron:3448148188', assets: {} }).confirmation).toEqual({})
  })
  it('shows own-account Bitcoin outputs without claiming proven change', () => {
    const view = fixture('bitcoin')
    const result = presentation(view, 'transfer', { chainGid: 'bip122:00000000da84f2bafbbc53dee25a72ae', assets: {}, sourceAddress: view.action.outputs[1].address })
    expect(result.confirmation).toEqual({})
    expect(result.groups.some(group => group.label === 'signing:ownAccountOutput')).toBe(true)
    expect(result.groups.filter(group => group.label === 'signing:inputs')).toHaveLength(view.action.inputs.length)
    expect(result.warnings).toContainEqual({ key: 'signing:bitcoinInputAmountsNotNetworkVerified' })
  })
  it.each([{ fee: 'bad' }, { vsize: 0 }, { inputs: null }])('cannot suppress safety UI with malformed Bitcoin data %#', extra => {
    const view = fixture('bitcoin')
    expect(presentCoreView({ kind: 'transfer', view: { ...view, action: { ...view.action, ...extra } } }, { chainGid: 'bip122:00000000da84f2bafbbc53dee25a72ae', assets: {} }).ok).toBe(false)
  })
  it('shows every nullable-address Bitcoin output in supplied order', () => {
    const view = fixture('bitcoin')
    view.action.kind = 'transaction'
    view.action.outputs.push({ address: null, amount: '0', script_pubkey: '6a01ab' })
    const result = presentation(view, 'transaction', { chainGid: 'bip122:00000000da84f2bafbbc53dee25a72ae', assets: {} })
    const outputs = result.groups.filter(group => group.label === 'signing:outputs')
    expect(outputs).toHaveLength(view.action.outputs.length)
    expect(outputs.at(-1)?.fields).toContainEqual({ label: 'signing:script', value: '6a01ab', monospace: true })
  })
  it('shows explicit EVM generic value/data without deriving business descriptions', () => {
    const view = fixture('evm')
    const built = view.action.built
    view.action.kind = 'contract_call'
    view.action.event = { to: built.to, value: built.value, data: built.calldata }
    const result = presentation(view, 'contract_call')
    expect(result.confirmation).toEqual({})
    expect(result.warnings).toContainEqual({ key: 'signing:opaqueContractCall' })
    expect(result.groups[0]?.fields).toContainEqual({ label: 'signing:calldata', value: built.calldata, monospace: true })
  })
  it('refuses malformed known actions instead of approving empty facts', () => {
    expect(presentCoreView({ kind: 'transfer', view: { family: 'evm', action: { kind: 'transfer', event: null } } }, context)).toEqual({ ok: false, error: { code: 'invalid-data' } })
  })
  it('refuses unknown actions', () => {
    expect(presentCoreView({ kind: 'call', view: { family: 'evm', action: { kind: 'call' } } }, context)).toEqual({ ok: false, error: { code: 'unsupported-action' } })
  })
})
