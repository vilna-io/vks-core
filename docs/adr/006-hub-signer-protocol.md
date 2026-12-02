# ADR-006 — Canonical data at the relay boundary

Status: accepted; wire schema owned by vks-proto.

## Decision

Core owns canonical artifacts and encrypted envelopes. The relay protocol in
[vks-proto](https://github.com/vilna-io/vks-proto) carries their exact bytes and
signatures; it does not redefine their signed field layouts. Core must not depend
on relay or signing-service implementations.

An untrusted relay can route visible headers but cannot authorize an intent,
replace participant consent or supply trusted identity keys. Resolved public keys
must be checked against participant fingerprints in the locally accepted
manifest before sealing messages or verifying signatures.

Enrollment and hello bodies are Core artifacts. Signed hello context binds the
intended peer and fresh nonce. Session generation is issued durably and
monotonically by the signer, not the relay; stream fencing enforcement belongs
to transport implementations. Protocol version 1 is separate from artifact
layout versions and does not promise compatibility between arbitrary binaries.

Acknowledgment, durable delivery, replay state, sequence enforcement, timeouts,
retention and session authentication are transport/service responsibilities, not
claims made by Core's stateless decoders. Receipt is not cryptographic acceptance.
Canonical validation is structural; callers enforce clocks and current lifecycle.

Historical frame inventories and transport defaults are not maintained here.
Use the owning protocol's documentation for current wire fields and semantics,
and [ADR-002](002-e2e-encryption.md) for envelope authentication.
