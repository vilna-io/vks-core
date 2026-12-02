# Changelog

## Unreleased

- Own captured Tron block observations without freezing or aliasing an adapter's cached block.
- Classify a well-formed TRC20 `false` return as `prerequisite-failed` / `reverted`; keep malformed and nonboolean returns `source-unavailable` / `invalid-response`.
- Replace the shared prepare barrel with explicit EVM, Bitcoin and Tron subpaths and functional action/dependency/control inputs.
- Add strict owned parameter acceptance, tolerant response reading, field-aware semantic comparison and safe typed preparation failures.
- Preserve first-create versus first-send baselines, exact Bitcoin selections/rates and Tron expense/reserve-increase rejection without UI asset/revision/endpoint context.
- Support opaque EVM/Tron calls and ordered Bitcoin transaction inspection/display; extend generic ingredient call matching and bounded long Tron envelope decoding.
- Present parameters, prepared facts and canonical Core Views as distinct structural sources, including ordered nullable-address Bitcoin outputs and full Tron reference/time fields.
- Document the clean caller migration and keep complete-parameter acceptance independent of IO, application workflow and publication.
- Encode Tron RPC `call_value` as an exact JSON integer, including int64 values above JavaScript's safe integer range; keep action DTO amounts as decimal strings.

## 0.1.1

- Reject incomplete or contradictory EVM payment/built View shapes before presentation succeeds.
- Preserve raw Tron resource facts and attach existing translation keys for consumer-owned localization.

## 0.1.0

- Introduce independent contracts, preparation and display exports.
- Move exact amounts/CAIP context, all existing EVM/Tron/Bitcoin preparation and pure prepared/validated presentation to the portable boundary.
- Keep RPC transport/policy/clock explicit, Maximum identity-free and four evidence variants observational.
- Treat sponsored EVM inner calls as opaque while retaining envelope cryptographic and funding guards.
- Move existing behavior tests to their owning layer; retain application scope, consent and uncertain-retry tests in consumers.
- The historical package release process is retired; `@vilna/vks-actions` is the approved future name, not a published version.
