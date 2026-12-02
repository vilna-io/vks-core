export interface TronFees {
  transactionFee: string
  createAccountFee: string
  createSystemFee: string
  createBandwidthRate: string
}
export function tronFeePreview(
  rawBytes: number,
  fees: TronFees,
  resources: { stake: string; free: string },
  activation: boolean,
) {
  // Transaction field 1: raw_data; field 2: one 65-byte signature. Result reserve
  // is java-tron's MAX_RESULT_SIZE_IN_TX (64); no signed bytes are constructed.
  const signedBytes = 1 + varintLength(rawBytes) + rawBytes + 2 + 65
  const bandwidth = BigInt(signedBytes + 64)
  const stake = BigInt(resources.stake),
    free = BigInt(resources.free)
  const burn = bandwidth * BigInt(fees.transactionFee)
  const activationFee = activation ? BigInt(fees.createSystemFee) : 0n
  const activationBandwidthFee = BigInt(fees.createAccountFee)
  const resourceCost = activation ? bandwidth * BigInt(fees.createBandwidthRate) : bandwidth
  const estimatedBandwidth = activation
    ? stake >= resourceCost
      ? 0n
      : activationBandwidthFee
    : stake >= bandwidth || free >= bandwidth
      ? 0n
      : burn
  return Object.freeze({
    rawBytes,
    signedBytes,
    bandwidth: bandwidth.toString(),
    resourceCost: resourceCost.toString(),
    activation,
    estimatedFeeBase: (activationFee + estimatedBandwidth).toString(),
    reserveBase: (activationFee + (activation ? activationBandwidthFee : burn)).toString(),
    feeCap: false as const,
  })
}

function varintLength(value: number) { let count = 1; while (value >= 128) { count++; value = Math.floor(value / 128) } return count }
