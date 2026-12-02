/** CAIP syntax only: parsing does not claim catalogue support or signing authority. */
export interface ChainIdentifier { readonly namespace: string; readonly reference: string }
export interface AssetIdentifier { readonly chainId: string; readonly namespace: string; readonly reference: string }
export function parseChainId(value: string): Readonly<ChainIdentifier> | null {
  const match = /^([-a-z0-9]{3,8}):([-_a-zA-Z0-9]{1,32})$/.exec(value)
  return match ? Object.freeze({ namespace: match[1]!, reference: match[2]! }) : null
}
export function parseAssetId(value: string): Readonly<AssetIdentifier> | null {
  const slash = value.indexOf('/')
  const chainId = value.slice(0, slash)
  if (slash < 0 || !parseChainId(chainId)) return null
  const match = /^([-a-z0-9]{3,8}):([-a-zA-Z0-9.%]{1,128})$/.exec(value.slice(slash + 1))
  return match ? Object.freeze({ chainId, namespace: match[1]!, reference: match[2]! }) : null
}
export function assetOnChain(assetGid: string, chainGid: string): boolean {
  return parseChainId(chainGid) !== null && parseAssetId(assetGid)?.chainId === chainGid
}
export function addressOnChain(addressGid: string, chainGid: string): string | null {
  const separator = addressGid.lastIndexOf(':')
  if (!parseChainId(chainGid) || addressGid.slice(0, separator) !== chainGid) return null
  const address = addressGid.slice(separator + 1)
  return /^[-.%a-zA-Z0-9]{1,128}$/.test(address) ? address : null
}
/** No metadata means no invented ticker/decimals; keep the entire signed context. */
export function rawAssetAmount(chainGid: string, assetGid: string, address: string, rawAmount: string) {
  if (!assetOnChain(assetGid, chainGid) || !address || !/^[0-9]+$/.test(rawAmount)) throw new Error('Invalid amount identity')
  return Object.freeze({ chainGid, assetGid, address, rawAmount })
}
