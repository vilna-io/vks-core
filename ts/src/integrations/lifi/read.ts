import type { LifiStep, LifiSwapRequestInput } from './provider-models.js'
import { freezeOwned } from '../../contracts/parameters.js'
import type { LifiAsset, LifiOptions, LifiProposal, LifiReadDeps, LifiSwapRequest, QuoteResult } from './types.js'
export class LifiAdapterError extends Error {
 constructor(readonly code: 'invalid-input' | 'unsupported-format' | 'identity-mismatch' | 'invalid-response', message: string) { super(message); this.name = 'LifiAdapterError' }
}
export function fail(code: LifiAdapterError['code'], message: string): never { throw new LifiAdapterError(code, message) }
export function object(value: unknown): Record<string, unknown> { if (!value || typeof value !== 'object' || Array.isArray(value)) fail('invalid-response', 'Expected provider object'); return value as Record<string, unknown> }
export function guard(options: LifiOptions) { options.signal?.throwIfAborted(); if (options.isCurrent && !options.isCurrent()) throw new DOMException('Preparation superseded', 'AbortError') }
export function uint(value: unknown): string { if (typeof value !== 'string' || !/^[0-9]+$/.test(value)) fail('invalid-response', 'Expected base-unit amount'); return value }
export function sameAddress(a: string, b: string, family: LifiAsset['family']) { return family === 'evm' ? a.toLowerCase() === b.toLowerCase() : a === b }
const networks: Record<string, number> = { 'eip155:1': 1, 'eip155:56': 56, 'tron:728126428': 728126428, 'bip122:000000000019d6689c085ae165831e93': 20000000000001 }
export async function resolveRequest(request: LifiSwapRequest, deps: LifiReadDeps, options: LifiOptions) {
 guard(options)
 if (!Number.isInteger(request.slippageBps) || request.slippageBps < 0 || request.slippageBps > 10000 || !/^[1-9][0-9]*$/.test(request.from.amount)) fail('invalid-input', 'Invalid amount or slippage')
 const assets = await Promise.all([request.from.assetId, request.to.assetId].map(id => deps.resolveAsset(id, options.signal)))
 guard(options)
 const from = assets[0]!, to = assets[1]!
 for (const [asset, id] of [[from, request.from.assetId], [to, request.to.assetId]] as const) {
  if (asset.assetId !== id || id.split('/')[0] !== asset.chainGid || networks[asset.chainGid] !== asset.providerChainId || !asset.providerTokenAddress || !['native', 'token'].includes(asset.kind) || (asset.kind === 'token' && !asset.contractAddress)) fail('unsupported-format', 'Unsupported or inconsistent asset metadata')
  const family = asset.chainGid.startsWith('eip155:') ? 'evm' : asset.chainGid.startsWith('tron:') ? 'tron' : 'bitcoin'
  if (asset.family !== family) fail('unsupported-format', 'Asset family mismatch')
 }
 if (from.chainGid === to.chainGid) fail('unsupported-format', 'Only cross-chain proposals are supported')
 const valid = await Promise.all([deps.validateAddress(from.chainGid, request.from.address, options.signal), deps.validateAddress(to.chainGid, request.to.address, options.signal)])
 guard(options)
 if (valid.some(value => !value)) fail('invalid-input', 'Invalid wallet address')
 const wire: LifiSwapRequestInput = { fromChainId: from.providerChainId, toChainId: to.providerChainId, fromTokenAddress: from.providerTokenAddress, toTokenAddress: to.providerTokenAddress, fromAmount: request.from.amount, fromAddress: request.from.address, toAddress: request.to.address, options: { allowSwitchChain: false, executionType: 'transaction', slippage: request.slippageBps / 10000 } }
 return { from, to, wire }
}
export function proposal(mode: LifiProposal['mode'], request: LifiSwapRequest, raw: unknown, from: LifiAsset, to: LifiAsset, routeId?: string): LifiProposal {
 const step = object(raw), action = object(step.action), estimate = object(step.estimate)
 if (typeof step.id !== 'string' || typeof step.tool !== 'string' || !['lifi', 'cross', 'swap'].includes(String(step.type))) fail('unsupported-format', 'Unsupported source step')
 if (step.executionType !== undefined && step.executionType !== 'transaction') fail('unsupported-format', 'Only unsigned transaction execution is supported')
 for (const key of Object.keys(action)) if (!['fromChainId', 'toChainId', 'fromToken', 'toToken', 'fromAmount', 'fromAddress', 'toAddress', 'slippage'].includes(key)) fail('unsupported-format', `Unsupported action field ${key}`)
 if (step.includedSteps !== undefined) {
  if (!Array.isArray(step.includedSteps)) fail('invalid-response', 'Invalid included steps')
  for (const rawIncluded of step.includedSteps) {
   const included = object(rawIncluded)
   if (!['swap', 'cross', 'protocol'].includes(String(included.type))) fail('unsupported-format', 'Unsupported included execution type')
   for (const key of Object.keys(included)) if (/transaction|message|signature|execution|typedData/i.test(key)) fail('unsupported-format', 'Included step requires unsupported user execution')
  }
 }
 for (const key of Object.keys(step)) if (/transaction|message|signature|execution|typedData/i.test(key) && !['transactionRequest', 'transactionId', 'executionType'].includes(key)) fail('unsupported-format', `Unsupported execution field ${key}`)
 const a = object(action.fromToken), b = object(action.toToken)
 if (action.fromChainId !== from.providerChainId || action.toChainId !== to.providerChainId || a.chainId !== from.providerChainId || b.chainId !== to.providerChainId || typeof a.address !== 'string' || typeof b.address !== 'string' || !sameAddress(a.address, from.providerTokenAddress, from.family) || !sameAddress(b.address, to.providerTokenAddress, to.family) || action.fromAmount !== request.from.amount || typeof action.fromAddress !== 'string' || typeof action.toAddress !== 'string' || !sameAddress(action.fromAddress, request.from.address, from.family) || !sameAddress(action.toAddress, request.to.address, to.family) || (action.slippage !== undefined && action.slippage !== request.slippageBps / 10000) || (estimate.fromAmount !== undefined && estimate.fromAmount !== request.from.amount)) fail('identity-mismatch', 'Provider changed requested swap identity')
 const expectedAmount = uint(estimate.toAmount), minimumAmount = uint(estimate.toAmountMin)
 if (BigInt(minimumAmount) > BigInt(expectedAmount)) fail('invalid-response', 'Invalid minimum output')
 if (estimate.executionDuration !== undefined && (typeof estimate.executionDuration !== 'number' || !Number.isFinite(estimate.executionDuration) || estimate.executionDuration < 0)) fail('invalid-response', 'Invalid duration')
 if (estimate.feeCosts !== undefined && !Array.isArray(estimate.feeCosts) || estimate.gasCosts !== undefined && !Array.isArray(estimate.gasCosts)) fail('invalid-response', 'Invalid fees')
 for (const costs of [estimate.feeCosts, estimate.gasCosts]) if (Array.isArray(costs)) for (const rawCost of costs) {
  const cost = object(rawCost)
  uint(cost.amount)
  if (cost.token !== undefined) object(cost.token)
 }
 const typed = structuredClone(step) as unknown as LifiStep
 return freezeOwned({ mode, request: structuredClone(request), step: typed, tool: typed.tool, ...(routeId === undefined ? {} : { routeId }), conditions: { expectedAmount, minimumAmount, ...(typed.estimate.feeCosts === undefined ? {} : { feeCosts: typed.estimate.feeCosts }), ...(typed.estimate.gasCosts === undefined ? {} : { gasCosts: typed.estimate.gasCosts }), ...(typed.estimate.approvalAddress === undefined ? {} : { approvalAddress: typed.estimate.approvalAddress }), ...(typed.estimate.executionDuration === undefined ? {} : { durationSeconds: typed.estimate.executionDuration }) } })
}
export async function requestQuote(input: LifiSwapRequest, deps: LifiReadDeps, options: LifiOptions = {}): Promise<QuoteResult> {
 input = structuredClone(input)
 const { from, to, wire } = await resolveRequest(input, deps, options)
 let response: unknown
 try { response = await deps.getQuote(wire, options.signal) } catch (error) { guard(options); if (error && typeof error === 'object' && (('code' in error && error.code === 1002) || ('provider_code' in error && error.provider_code === 1002))) return { status: 'no-route' }; throw error }
 guard(options)
 return { status: 'available', proposal: proposal('quote', input, response, from, to) }
}
export async function requestRoutes(input: LifiSwapRequest, deps: LifiReadDeps, options: LifiOptions = {}): Promise<readonly LifiProposal[]> {
 input = structuredClone(input)
 const { from, to, wire } = await resolveRequest(input, deps, options)
 let raw: unknown
 try { raw = await deps.getRoutes(wire, options.signal) } catch (error) { guard(options); if (error && typeof error === 'object' && (('code' in error && error.code === 1002) || ('provider_code' in error && error.provider_code === 1002))) return []; throw error }
 const response = object(raw); guard(options)
 if (!Array.isArray(response.routes)) fail('invalid-response', 'Missing routes')
 return response.routes.map(raw => { const route = object(raw); if (!Array.isArray(route.steps) || route.steps.length !== 1) fail('unsupported-format', 'Expected one source transaction step'); return proposal('route', input, route.steps[0], from, to, typeof route.id === 'string' ? route.id : undefined) })
}
