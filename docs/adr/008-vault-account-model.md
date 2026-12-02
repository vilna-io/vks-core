# ADR-008 — Vault/account identity and offline certificates

Status: accepted.

## Decision

A vault is a signer roster under one access rule. An account is one key in one
address format inside that vault. Accepting the roster/rule does not require
repeating that consent for each key. A vault contains no account templates,
protocol block or address format; an account is not bound to a single network.

VaultHash covers version, VaultID, participant IDs and identity/encryption
fingerprints, access rule and window. Labels, names and roles do not affect it.
AccountManifestHash covers version, AccountID, VaultHash, address format,
protocol block, key epoch and window, not the not-yet-generated public key.
AccountID supplies uniqueness without a separate nonce. Participant encoding
sorts a copy, and validation requires the input roster to be sorted too.

AccountCertificate embeds both manifests and their exact hashes so verification
needs no relay lookup. Acceptances remain outside Canonical(): participants sign
the certificate hash, which must exist before any acceptance. The file container
carries acceptances separately.

## Verification and trust

The [artifacts reference](../../artifacts/README.md) owns the fifteen checks.
VerifyDraft performs the first thirteen; Verify adds complete participant
acceptance and acceptance-signature checks. Every check runs even if another
fails. Completeness is separate from agreement or signature validity so empty
sets cannot pass vacuously. Address derivation uses the caller's explicit
chain.Set: an absent family fails, never skips verification.

Address derivation alone cannot reject a self-consistent key/address substitution;
participant attestations must agree with the certificate. Suite profiles validate
key shape and activation signatures rather than assuming every key is secp256k1.

An internally consistent certificate does not prove that its participants exist
or that keys belong to real operators. A fabricated roster with fabricated valid
signatures can be internally valid. Establish external trust through an
independent comparison of address format, address and certificate hash against
trusted local state. Core has no network, trusted directory or custody state to
do this itself. The model does not add share recovery or key rotation.
