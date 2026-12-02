# ADR-002 — Authenticated HPKE envelopes

Status: accepted.

## Decision

Use HPKE base mode with X25519/HKDF-SHA256/ChaCha20-Poly1305 and a separate
Ed25519 signature over the canonical header, encapsulation and ciphertext.
The implementation uses the pinned Go standard library's crypto/hpke.
The MPC suite named in the header is independent of this fixed HPKE ciphersuite.

Verify the sender signature before using the recipient private key or opening
AEAD. Header bytes serve as both HPKE info and AAD and bind account, manifest,
epoch, attempt and routing context. A valid replacement HPKE body under the same
header must still fail the outer signature: header integrity alone does not
prove sender identity. Preserve the hostile body-substitution regression test.

Header layout and signer protocol are independently versioned; unknown values
fail, with no compatibility fallback. Expiry, deduplication, sequence policy and
transport limits belong to callers. Context binding is not replay prevention.
Seal rejects plaintext over 4 MiB; transport owners enforce total frame limits.

## Entropy and key lifecycle

Production key generation requires cryptographic randomness. Encryption-key
generation reads explicit entropy before constructing the X25519 private key;
it must not silently depend on a standard-library custom-reader mode.
HPKE encapsulation uses fresh internal randomness: Seal's reader parameter does
not make ciphertext deterministic. The envelope vector reproduces header/key
facts and opens a recorded valid ciphertext sample rather than expecting newly
sealed ciphertext to match it byte for byte.

Core provides no key rotation or share recovery protocol. Long-lived encryption
key compromise cannot be repaired merely by changing a catalog entry; replacement
requires a separately designed, authenticated lifecycle.

See [envelope](../../envelope/README.md) for API constraints and error categories.
