# chaintest

A separate Go module providing `chaintest.Run(t, family, fixture)` for
`chain.Family` conformance. Fixtures contain public keys, signatures and intent
bytes only, never secret key material.

## Coverage

The suite checks format/family identity, deterministic address derivation,
network admission, native and foreign params, unsupported actions, nonempty plans
with unique request indices, signature coverage, assembly bytes/transaction ID,
and valid views whose digests match preparation order.

`PayloadBindsChainGID` selects the network-substitution test, not whether to test:

- `true`: substitute another admitted network; payload mismatch must return
  `chain.ErrIntentInvalid`. Only a format with no second admitted network can skip.
- `false`: substitute an unsupported network; direct preparation must return
  `chain.ErrChainGIDUnsupported`.

An admission-only check must not pass as cryptographic payload binding. A fixture
with no payload network binding must never skip the network protection check.
Internal mutation fixtures exercise rejection behavior, not just happy paths.

## Development

Use the root mise checks for the root and nested modules. Local conformance must
exercise the in-tree root; separate `GOWORK=off` qualification checks remote pins.
