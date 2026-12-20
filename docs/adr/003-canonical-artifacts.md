# ADR-003 — Canonical artifacts and exact bytes

Status: accepted.

## Decision

Core owns one positional codec and one artifact schema. The
[canonical package](../../canonical/README.md) defines encoding and hashing;
transport schemas carry opaque canonical bytes, not a second signed-field model.

Preserve canonical bodies, identity signatures, certificate-container bytes,
envelope ciphertext and raw transaction/result bytes exactly. Do not JSON-round-trip,
normalize or reconstruct signed data before verification or storage. Decoders
return owned byte copies, require minimal prefixes and exact field counts/end,
and reject unsupported versions. No dual decoding or legacy fallback is provided.

Domains distinguish claim purpose; layout version is the first signed body field.
The current domain registry uses `_V1` names, including separate vault and account
manifest domains and a transaction-result domain distinct from approval/intent.
Do not change domains merely to rename a layout. Current artifact layouts,
envelope header and certificate-file container each use version 1; their version
axes remain independent from the signer protocol version.

## Account and transaction boundaries

VaultHash and AccountManifestHash are hashes of their respective exact manifests.
An invitation is not interchangeable with an account configuration. DKG,
activation, certificate, approval, result and envelope records retain their
explicit account/manifest/epoch and applicable attempt bindings. A pre-attempt
approval must not invent a signing attempt ID. A result is immutable output.

IntentKind is nonempty at the artifact boundary; the family owns its closed
Actions set. Family payload and outer network/action must agree before digest
construction. FormTransaction and FormIngredient must remain distinct through
parameters, views and assembly. None of these rules changes canonical bytes.

## Evidence requirements

Each produced artifact needs an owning reproducible vector. Tests compare exact
encoding, hashes, signatures and decode/re-encode round trips. The root vector
catalog checks coverage in both directions; root generation belongs to vectors/gen,
while family modules own their vectors. Regeneration is not evidence that a
changed cryptographic format is compatible.

See [artifacts](../../artifacts/README.md) for bindings and
[ADR-008](008-vault-account-model.md) for certificate verification and trust limits.
