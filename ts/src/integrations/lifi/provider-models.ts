/** LI.FI wire shapes consumed by this adapter; responses still require runtime validation. */

export interface LifiToken {
  /** Provider token identifier; native and non-EVM identifiers are preserved. */
  address: string;
  /** Token symbol. */
  symbol: string;
  /** Token name. */
  name?: string;
  /**
     * @minimum 0
     * @maximum 255
     */
  decimals: number;
  /**
     * @minimum 1
     * @maximum 9007199254740991
     */
  chainId: number;
  /** Provider USD estimate. */
  priceUSD?: string;
  /** Display logo URI; never a forwarding destination. */
  logoURI?: string;
}

export interface LifiAction {
  /**
     * @minimum 1
     * @maximum 9007199254740991
     */
  fromChainId: number;
  /**
     * @minimum 1
     * @maximum 9007199254740991
     */
  toChainId: number;
  fromToken: LifiToken;
  toToken: LifiToken;
  /** @pattern ^[0-9]+$ */
  fromAmount: string;
  /** Source wallet address. */
  fromAddress?: string;
  /** Destination wallet address. */
  toAddress?: string;
  /**
     * @minimum 0
     * @maximum 1
     */
  slippage?: number;
}

export interface LifiFeeCost {
  /** Tool-specific fee label; not a stable enum. */
  name: string;
  /** Provider fee explanation. */
  description?: string;
  /** Fraction of amount, not a percentage display value. */
  percentage: string;
  token: LifiToken;
  /** @pattern ^[0-9]+$ */
  amount?: string;
  /** USD estimate. */
  amountUSD: string;
  /** Already reflected in quoted amounts when true; do not subtract again. */
  included: boolean;
}

export interface LifiGasCost {
  /** Provider gas cost category. */
  type: string;
  /** @pattern ^[0-9]+$ */
  price?: string;
  /** @pattern ^[0-9]+$ */
  estimate?: string;
  /** @pattern ^[0-9]+$ */
  limit?: string;
  /** @pattern ^[0-9]+$ */
  amount: string;
  /** USD estimate. */
  amountUSD?: string;
  token: LifiToken;
}

export interface LifiEstimate {
  /** Provider tool key. */
  tool?: string;
  /** @pattern ^[0-9]+$ */
  fromAmount?: string;
  /** @pattern ^[0-9]+$ */
  toAmount: string;
  /** @pattern ^[0-9]+$ */
  toAmountMin: string;
  /** Allowance spender where supplied. */
  approvalAddress?: string;
  /** @minimum 0 */
  executionDuration?: number;
  feeCosts?: LifiFeeCost[];
  gasCosts?: LifiGasCost[];
}

export interface LifiToolDetails {
  /** Provider tool key. */
  key: string;
  /** Provider tool name. */
  name: string;
  /** Provider tool logoURI. */
  logoURI?: string;
}

export interface LifiIncludedStep {
  /** Provider step ID. */
  id: string;
  /** Provider step type; internal steps are not separate user transactions. */
  type: string;
  /** Provider tool key. */
  tool: string;
  toolDetails: LifiToolDetails;
  action: LifiAction;
  estimate: LifiEstimate;
}

/**
 * Unsigned transaction execution; message signing is unsupported.
 */
export type LifiStepExecutionType = typeof LifiStepExecutionType[keyof typeof LifiStepExecutionType];


export const LifiStepExecutionType = {
  transaction: 'transaction',
} as const;

export type LifiTronContractType = typeof LifiTronContractType[keyof typeof LifiTronContractType];


export const LifiTronContractType = {
  TriggerSmartContract: 'TriggerSmartContract',
} as const;

export interface LifiTronCallValue {
  /** Base58 owner address when tronTransaction.visible is true; otherwise 41-prefixed hex. */
  owner_address: string;
  /** Base58 contract address when tronTransaction.visible is true; otherwise 41-prefixed hex. */
  contract_address: string;
  /**
     * @minimum 0
     * @maximum 9007199254740991
     */
  call_value?: number;
  /** Unprefixed call bytes. */
  data: string;
}

export interface LifiTronParameter {
  value: LifiTronCallValue;
  /** Protobuf type URL; not fetched. */
  type_url: string;
}

export interface LifiTronContract {
  parameter: LifiTronParameter;
  type: LifiTronContractType;
}

export interface LifiTronRawData {
  contract: LifiTronContract[];
  /** Unprefixed reference bytes. */
  ref_block_bytes: string;
  /** Unprefixed reference hash. */
  ref_block_hash: string;
  /**
     * @minimum 0
     * @maximum 9007199254740991
     */
  expiration: number;
  /**
     * @minimum 0
     * @maximum 9007199254740991
     */
  timestamp: number;
  /**
     * @minimum 0
     * @maximum 9007199254740991
     */
  fee_limit: number;
}

export interface LifiTronTransaction {
  visible?: boolean;
  /** Provider raw-data hash. */
  txID: string;
  raw_data: LifiTronRawData;
  /** Unprefixed serialized TransactionRaw. */
  raw_data_hex: string;
}

export interface LifiTransactionCustomData {
  /** Tron contract type. */
  contractType?: string;
  tronTransaction?: LifiTronTransaction;
}

export interface LifiTransactionRequest {
  /** Source wallet address. */
  from?: string;
  /** Family-specific destination. */
  to?: string;
  /**
     * @minimum 1
     * @maximum 9007199254740991
     */
  chainId?: number;
  /** Family-specific provider bytes: EVM calldata, Bitcoin PSBT, or Tron serialized TransactionRaw, not Tron calldata. Never pass directly as generic VKS signing parameters. */
  data: string;
  /** Provider native value, commonly hex encoded. */
  value?: string;
  /** Provider gas limit, or Tron fee_limit in sun, commonly hex encoded. */
  gasLimit?: string;
  /** Provider gas price. */
  gasPrice?: string;
  /** Provider maximum gas fee. */
  maxFeePerGas?: string;
  /** Provider priority fee. */
  maxPriorityFeePerGas?: string;
  customData?: LifiTransactionCustomData;
}

export interface LifiStep {
  /** Provider step ID. */
  id: string;
  /** Provider step type. */
  type: string;
  /** Tool key. */
  tool: string;
  toolDetails: LifiToolDetails;
  action: LifiAction;
  estimate: LifiEstimate;
  includedSteps?: LifiIncludedStep[];
  /** Provider integrator identifier. */
  integrator?: string;
  /** Unsigned transaction execution; message signing is unsupported. */
  executionType?: LifiStepExecutionType;
  /** Provider correlation identifier carried when preparing a step, not an on-chain transaction hash. */
  transactionId?: string;
  transactionRequest?: LifiTransactionRequest;
}

export type LifiRouteOptionsInputExecutionType = typeof LifiRouteOptionsInputExecutionType[keyof typeof LifiRouteOptionsInputExecutionType];


export const LifiRouteOptionsInputExecutionType = {
  transaction: 'transaction',
} as const;

export type LifiRouteOptionsInputOrder = typeof LifiRouteOptionsInputOrder[keyof typeof LifiRouteOptionsInputOrder];


export const LifiRouteOptionsInputOrder = {
  CHEAPEST: 'CHEAPEST',
  FASTEST: 'FASTEST',
} as const;

export interface LifiToolSelectionInput {
  allow?: string[];
  deny?: string[];
  prefer?: string[];
}

export interface LifiRouteOptionsInput {
  /**
     * @minimum 0
     * @maximum 1
     */
  slippage: number;
  order?: LifiRouteOptionsInputOrder;
  allowSwitchChain: false;
  executionType: LifiRouteOptionsInputExecutionType;
  bridges?: LifiToolSelectionInput;
  exchanges?: LifiToolSelectionInput;
}

export interface LifiSwapRequestInput {
  /**
     * @minimum 1
     * @maximum 9007199254740991
     */
  fromChainId: number;
  /**
     * @minimum 1
     * @maximum 9007199254740991
     */
  toChainId: number;
  /** Provider source identifier, including native tokens. */
  fromTokenAddress: string;
  /** Provider destination identifier. */
  toTokenAddress: string;
  /** @pattern ^[1-9][0-9]*$ */
  fromAmount: string;
  /** Source wallet. */
  fromAddress: string;
  /** Recipient wallet. */
  toAddress: string;
  options: LifiRouteOptionsInput;
}
