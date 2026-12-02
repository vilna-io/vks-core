# ADR-007 — Build-independent secp256k1 behavior

Status: accepted.

## Decision

Use github.com/decred/dcrd/dcrec/secp256k1/v4 directly for Core secp256k1
verification and recovery. Do not import CGO-switched go-ethereum/crypto into
this production package, even transitively. Importers may use different CGO
settings; security bytes and acceptance must not depend on those settings.
The non-test import graph guard enforces this independently of CGO-free checks.

A go-ethereum dependency elsewhere, including an independent test oracle or the
nested EVM module's transaction encoding, does not permit reintroducing that
switched implementation into this package.

## Compatibility constraints

Verify must explicitly reject high-S signatures. A mathematically valid high-S
twin is still malleable and cannot be accepted as another representation of an
attestation. Preserve the direct high-S rejection regression.

RecoverParity must not acquire that policy: it accepts a valid high-S twin and
returns the opposite parity. EVM assembly checks low-S before recovery. Moving
the check changes which boundary and sentinel reports the error.

ParseDER validates canonical positive bounded-width DER, not group-order range.
Verification checks scalar ranges. Public keys use only 65-byte uncompressed
SEC1. Recovery confirms one of parity 0/1 against the expected public key; it
never substitutes an unverified zero for missing recovery metadata.

Independent vectors must retain parsing-versus-verification distinctions and
avoid serializers that normalize high-S fixtures. See the
[package reference](../../secp256k1/README.md).
