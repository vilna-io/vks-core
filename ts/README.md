# @vilna/vks-actions

Portable ESM contracts, family preparation and pure display. There is no root runtime export or shared `/prepare` barrel. Package publication is independent from Go modules.

## Modules

- `/contracts`: canonical `ActionParameters`, family parameters and `TransactionView` types; `parseActionParameters`, `readActionParameters`, `sameActionParameters`; exact amount/CAIP helpers; preparation data/control/error types.
- `/prepare/evm`: `prepareEvm`, `checkEvmPrepared`, `checkEvmSendable`, `inspectEvmParameters`, `maximumEvm`; `createEvmRpc`, `evmAddress`, ingredient codec/inspection and `matchesEvmSourceCall`.
- `/prepare/bitcoin`: the corresponding five Bitcoin operations; `bitcoinAddressScript`, exact `bitcoinFeeRate`, `createBitcoinRpc` and existing selection/size/dust helpers.
- `/prepare/tron`: the corresponding five Tron operations for native, resource, token and generic calls; RPC/protobuf/fee helpers, `readTronResourceSnapshot`, and checksum-validating `tronAddressPayload` (21-byte lowercase hex including the `41` prefix).
- `/display`: `presentParameters`, `presentPrepared`, `presentCoreView`, presentation types and pure formatting helpers.
- `/integrations/lifi`: `requestQuote`, `requestRoutes`, `readAllowance`, `prepareApproval`, `prepareSwap`; narrow cross-chain provider adaptation without an application workflow.

EVM and Tron support opaque `contract_call` actions. Complete Bitcoin `transaction` parameters retain ordered inputs, sequences, outputs, `version` and `lock_time`. These modules do not verify signed Bitcoin results or run LI.FI workflows.

Ingredient inspection verifies EIP-712 action and EIP-7702 authorization
bindings synchronously using micro-eth-signer. Hashing and Base58Check encoding
use Noble and Scure; these helpers do not create wallet or network clients.
An ingredient authority proof is not a guarantee that a node will accept the
transaction. In particular, authorization inspection retains its existing
`s < 2^255` boundary; EIP-7702 execution requires the stricter low-S bound.

## LI.FI boundary

The caller supplies typed provider/read ports, asset metadata and address validation; credentials, route selection, approvals, consent, commands and retries remain application-owned. The adapter does not execute or track an exchange.

Bitcoin PSBT inputs and every ordered output are authoritative. Provider `transactionRequest.to` must identify a retained output; `value` is request metadata, not the bridge output or total debit. Included fee estimates do not replace actual output amounts or the declared-input fee. Tron structured addresses follow `visible` and must agree with raw protobuf bytes. Unknown signing attachments and message execution are refused, not discarded.

Adapter failures expose the closed `LifiAdapterError.code`; dependency access/cancellation failures propagate. Provider estimates never prove destination effects, settlement or a transaction's full exposure.

## Pure acceptance versus preparation

`parseActionParameters(unknown)` strictly accepts action parameters. It returns `{ok:true,parameters}` or `{ok:false,issues:[{code,path}]}`; unknown fields are rejected recursively. Accepted data is independently owned and recursively frozen without rewriting numbers, order or signed bytes. Known payload data is bounded to 1 MiB. This is structural acceptance, not signing or execution validation.

`readActionParameters(unknown)` tolerates additive response metadata and returns a complete known variant or `null`. `sameActionParameters(left,right)` compares recognized semantic fields: numeric decimal values and EVM hex/address case are equivalent; byte strings and ordered arrays remain distinct. Bitcoin omitted/zero transfer change is equivalent. Callers choose the strict or tolerant boundary deliberately.

A client with complete parameters uses these pure functions directly. It does not fabricate RPC/time evidence or call preparation just to wrap an accepted action. Explicit `inspectFParameters({chainGid,sourceAddress,parameters},deps,options)` can subsequently read current technical facts without returning replacement parameters or claiming to restore lost monetary consent.

## Functional preparation

```ts
import { prepareEvm, type EvmPreparationDeps } from '@vilna/vks-actions/prepare/evm'
import { presentPrepared } from '@vilna/vks-actions/display'

async function preview(deps: EvmPreparationDeps, signal: AbortSignal) {
  const prepared = await prepareEvm({
    chainGid: 'eip155:1',
    sourceAddress: '0x1111111111111111111111111111111111111111',
    action: {
      kind: 'transfer',
      to: '0x2222222222222222222222222222222222222222',
      amount: '10000000000000000',
      payment: { mode: 'self' },
    },
  }, deps, { signal })
  return { prepared, display: presentPrepared(prepared, {
    chainGid: prepared.chainGid,
    sourceAddress: prepared.sourceAddress,
    assets: {}, // Unknown metadata leaves exact raw amounts visible.
  }) }
}
```

IO operations use `(input,deps,options?)`; `options` is only `{signal?,isCurrent?}`. A stale `isCurrent` call is an `AbortError`, not a financial refusal. Inputs are copied before the first await; results and nested collections are frozen. There are no timers, background reads, writes, signing, broadcasts or automatic retries.

- EVM input is `{chainGid,sourceAddress,action}`. Transfer/token/call actions carry explicit `payment:{mode:'self'|'sponsored',...}`. Self `nonce`, `gas_limit`, and the **paired** fee caps are optional derivation inputs. Explicit values are checked and preserved. Manual gas still awaits estimation; revert/malformed estimates cannot be bypassed. Admitted unavailable-estimate/manual outcomes are typed observations. The existing 5/4 headroom and `2*nextBaseFee+tip` recommendation remain. Sponsored authorization/delegate nonce are derived only when omitted; explicit authorization is not rewritten. For sponsor envelopes, `sourceAddress` is the **sponsor wallet**, `action.to` the user wallet, and `action.ingredient` is unchanged.
- Bitcoin input is `{chainGid,sourceAddress,addressFormat,action:{kind:'transfer',to,amount},selectedOutpoints?,feeRate?}`. Explicit nonempty selections preserve order; absent/duplicate/incompatible coins are errors. Otherwise the existing largest-first/500-input selection and dust-change policy apply. Fee rates use exact bigint numerator/denominator. Complete ordered transactions use strict acceptance and inspection, never transfer reselection. Generic size/fee/dust inspection follows the canonical conservative 100000-vB policy, CompactSize lengths and unspendable-script exemption.
- Tron input is `{chainGid,sourceAddress,action,expiryDurationMs?,reference?,tokenDecimals?}`. `reference` contains all four `ref_block_bytes`, `ref_block_hash`, `timestamp_unix_ms`, `expiration_unix_ms` fields; it cannot coexist with duration and is never refreshed. Default duration remains one hour, explicit duration is positive safe milliseconds through 24 hours. Native retains its distinct fee algorithm. TRC20 simulation/return checks and admitted fallback remain token-specific. Generic calls preserve target/value/data and explicit `fee_limit`; missing limits require an estimate. An explicit cap can cover an explicitly unsupported/unavailable estimate without inventing energy evidence. The bounded signed Tron envelope decoder supports long generic payloads and minimal multi-byte lengths.

Dependencies are caller-owned typed read ports, chain/delegate/protocol configuration and clocks. `create*Rpc(endpoint,readRpcText)` are optional adapters; endpoint, credentials and headers stay in closures. EVM/Tron adapters accept an optional third `{isAccessError}` argument when their transport needs access-error classification. Preparation dependencies carry `isAccessError` too. Recognized access errors and cancellation propagate unchanged; safe `ActionPreparationError` exposes stable `code` and a closed `details.reason` union, never an upstream message/URL/details dictionary.
When a completed Bitcoin read fails with a recognized access error, that error takes precedence over concurrent scope invalidation. Cancellation still prevents stale successful or ordinary failed reads from publishing results; it must not hide a protected access denial.

Tron action amounts remain decimal strings. The optional RPC adapter emits `call_value` as a numeric JSON token without rounding, including the full int64 range required by the node's HTTP parser.
TRC20 preparation rejects an observed token balance below the requested amount
with `prerequisite-failed` / `insufficient-funds` before transfer simulation or
Energy estimation; a predictable token-funds refusal is not an unavailable RPC.
An explicit ABI `false` is refused as `prerequisite-failed` / `reverted`, not a
source failure; malformed or nonboolean returns remain `source-unavailable` /
`invalid-response`. Successful true or empty returns retain existing behavior.
Resource/action block observations are owned snapshots taken before later reads;
freezing a result never freezes the adapter's cached block.

`sourceId` is a caller-supplied opaque adapter identity, not a URL/hash of credentials. Change it when read configuration changes. Bitcoin has separate RPC `sourceId` and `utxoSourceId`; `readUtxos({chainGid,sourceAddress},signal)` must return a complete authorized snapshot. EVM uses `deps.chainGid` and `deps.rpc`; Tron uses `deps.network` and `deps.rpc`. Clocks describe collection attempts, not atomic snapshots or reservations.

Prepared values bind `family`, `chainGid`, `sourceAddress` and `parameters`. EVM observations have closed self/sponsored/delegation variants; Bitcoin observations retain exact rate provenance, scripts, selected-calculation facts and owned available coins. Tron retains native/action fee distinctions with typed resource/action evidence. Parameters remain the source of signed facts; observations are never trusted wire fields.

## Validation and maximum amounts

`checkFPrepared(prepared,deps,options)` returns `Promise<void>` and preserves the stricter **before-first-create** baseline/economic checks. `checkFSendable` returns `Promise<void>` and preserves the distinct immutable **before-first-send** feasibility checks. Neither returns repriced or refreshed parameters. Tron rejects expense **or reserve** increases even when balance is sufficient; resource recovery is not a new hard fee cap. Saved Tron inspection needs neither a draft nor asset metadata.

`maximumF` remains an amount-free ready/unavailable operation for supported transfers only. EVM takes `{asset:{kind:'native'}|{kind:'token',contract},payerAddress,...}` and optional `EvmMaximumDeps.nativeAssetGid`; if fee identity is unavailable it returns `unavailable-estimate` with known principal funds, omitting unknown native asset identity rather than fabricating it. Bitcoin/Tron maximum inputs have no UI asset snapshot. Unknown balances have no `funds` property, never a fabricated zero. Bitcoin ready results retain `chosenOutpoints` for explicit preparation.

Only action parameters cross the signing API boundary. Application context, consent,
authorization, transport access, uncertain-request replay handling and publication
remain caller responsibilities. Presentation stages are `parameters`, `prepared`
and `core-view`, never verified. Render all ordered Bitcoin outputs/scripts,
including null addresses, OP_RETURN and own-account outputs. Generic calls show
full target/value/data, not predicted token or bridge effects.

Manual-gas eligibility is explicit error data, not prose or a generic read failure: only `ActionPreparationError` with `code === 'source-unavailable'` and `details.stage === 'gas-estimate'` can offer the existing override; exclude `details.category === 'malformed'` or `'revert'`. Check `'stage' in error.details` to narrow the closed union. Categories are `rpc`, `revert`, `unsupported`, `http`, `network`, `malformed`, `timeout`. Other read failures have no estimate stage; access/cancellation remain separate.

Dependency types are narrowed where operations do not use preparation context: `EvmSendableDeps` omits the clock; `EvmMaximumDeps` omits clock/source identity. `BitcoinSendableDeps` needs only independent source identities, genesis/UTXO reads and access classification; `BitcoinInspectionDeps` adds a real clock. `BitcoinMaximumDeps` omits clock/source identities. Bitcoin's fee-rate reader is optional when an explicit rate is supplied.

## Development

From the repository root, install the mise-pinned tools and run:

```sh
mise run ts:install
mise run check
```

Import the documented subpaths; the package has no root runtime export.

### Package release qualification

From a clean checkout, run from `ts/`:

```sh
mise install --locked
mise run release:qualify
```

This installs dependencies without lifecycle builds, runs the existing check
(which builds once), then packs with `npm pack --ignore-scripts`. It inspects
identity, exports, declaration files, license and archive contents, installs
that archive into an isolated temporary consumer, checks all public TypeScript
subpath imports and representative runtime behavior, audits the consumer's
production dependencies, and dry-runs publication of the same archive.
Any reported vulnerability stops qualification before candidate outputs are
created. Successful outputs are `release/*.tgz` and `release/candidate.json`.
Remove `release/` before another qualification. For ordinary development,
`mise run install` and `mise run check` remain the individual commands.

The **Release npm SDK** manual workflow uses the version already committed in
`package.json` and `package-lock.json`; it does not choose or bump a version.
The current `0.0.0` is retained for local dry runs. SDK versions are independent
of Go modules and use source tags `ts/vVERSION`. Existing source tags or used
npm versions cannot be overwritten.

`publish` defaults to false. Only a successful qualification on the default
branch can publish when enabled. Its separate publication job uses npm trusted
publishing (GitHub OIDC, npm 11.5.1 or newer), not a long-lived npm token. It
publishes the downloaded, tested archive with public npmjs access, without
rebuilding, then creates its source tag at the qualified commit. If publication
succeeds but tag creation fails, investigate before retrying: npm will reject
the already-published version rather than silently republish it.

Action models derive from Core's runtime schema in `src/contracts/parameters.ts`.
Signer views remain generated from the signer-only public contract. Normal
generation reads committed snapshots; `sync-contracts` uses immutable pins in
`contracts/sources.json`. Do not hand-edit generated models or snapshots.
Qualification must inspect the packed artifact and exercise independent ESM
imports; source tests alone do not qualify the package contents.
