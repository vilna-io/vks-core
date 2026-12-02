import { prepareEvm, evmAddress } from '../../prepare/evm/index.js'
import { prepareTron, tronAddressPayload } from '../../prepare/tron/index.js'
import type { PreparedEvm, PreparedTron } from '../../contracts/preparation.js'
import type { AllowanceReadDeps, ApprovalDeps, LifiOptions, TokenAllowanceInput, TokenApprovalInput } from './types.js'
import { fail, guard, uint } from './read.js'
export const UINT256_MAX = ((1n << 256n) - 1n).toString()
async function validate(input: TokenAllowanceInput) {
 if (!['evm', 'tron'].includes(input.family) || input.family === 'evm' && !['eip155:1', 'eip155:56'].includes(input.chainGid) || input.family === 'tron' && input.chainGid !== 'tron:728126428') fail('invalid-input', 'Invalid allowance network')
 try {
  const addresses = [input.token, input.owner, input.spender]
  if (input.family === 'evm') for (const address of addresses) evmAddress(address)
  else await Promise.all(addresses.map(tronAddressPayload))
 } catch { fail('invalid-input', 'Invalid allowance address') }
}
export async function readAllowance(input: TokenAllowanceInput, deps: AllowanceReadDeps, options: LifiOptions = {}): Promise<string> {
 input = structuredClone(input); guard(options); await validate(input); guard(options)
 const amount = uint(await deps.readTokenAllowance(input, options.signal)); guard(options)
 if (BigInt(amount) > BigInt(UINT256_MAX)) fail('invalid-response', 'Allowance exceeds uint256')
 return amount
}
export async function prepareApproval(input: TokenApprovalInput, deps: ApprovalDeps, options: LifiOptions = {}): Promise<PreparedEvm | PreparedTron> {
 input = structuredClone(input); guard(options); await validate(input); guard(options)
 const amount = uint(input.amount)
 if (BigInt(amount) > BigInt(UINT256_MAX)) fail('invalid-input', 'Approval exceeds uint256')
 if (input.family === 'evm') {
  if (!deps.evm || !input.payment) fail('invalid-input', 'Explicit EVM preparation context required')
  return prepareEvm({ chainGid: input.chainGid, sourceAddress: input.owner, action: { kind: 'erc20_approve', token: input.token, spender: input.spender, amount, payment: input.payment } }, deps.evm, options)
 }
 if (!deps.tron) fail('invalid-input', 'Tron preparation context required')
 const spender = await tronAddressPayload(input.spender)
 const data = `0x095ea7b3${spender.slice(2).padStart(64, '0')}${BigInt(amount).toString(16).padStart(64, '0')}`
 return prepareTron({ chainGid: input.chainGid, sourceAddress: input.owner, action: { kind: 'contract_call', to: input.token, value: '0', data } }, deps.tron, options)
}
