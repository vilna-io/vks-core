# support

Release versions, minor lines and capability names that a coordination hub and
a signer node use to talk about software versions.

## Contract

`ParseRelease` accepts only `MAJOR.MINOR.PATCH` in decimal: no leading zeros,
no `v` prefix, no pre-release or build suffix, no surrounding space, and each
number at most 999999. `Release.String` returns the same form. `Release.Compare`
and `Line.Compare` return -1, 0 or 1. `Release.Line` drops the patch number;
`Line.String` renders it as `MAJOR.MINOR`.

`ParseCapability` accepts names matching
`^[a-z][a-z0-9]*(\.[a-z0-9]+)+\.v[1-9][0-9]*$` of at most 64 bytes, such as
`transaction.sign.v1`. A well-formed name this build has never seen is valid;
only malformed names fail. `NormalizeCapabilities` parses a list, sorts it in
byte order and refuses duplicates and more than 64 entries, the form a signed
body needs. `CapabilitySet` gives a `Set` with `Has` and `Missing`.
`FamilyV1` builds `family.<id>.v1` without checking that the family is known.

## Support policy

A `Policy` lists the minor lines a hub accepts, ascending and unique, at most
64. Every line but the newest has a deadline (`SupportedUntilUnixMs`); a line
may also name a `MinimumPatch` enforced from `MinimumPatchFromUnixMs`.
`Validate` checks this shape and returns `ErrInvalid`; it does not check the
signature.

`Evaluate(release, now)` applies these rules in order:

1. A line newer than every policy line is admitted as supported, so a signer
   may update before the policy does.
2. A line the policy does not list is refused with `line_unknown`.
3. A line at or past its deadline is refused with `line_expired`.
4. A patch below the line's minimum is refused with `patch_required` once that
   minimum is enforced.
5. Anything else is admitted. The status names the newest release the policy
   knows, whether an update is available, and the earliest deadline the
   release faces: its line's deadline, or the moment a pending mandatory
   patch is enforced.

A refusal carries `MinimumRelease`: the oldest release the policy accepts now
on the refused release's own line or a newer one, never an older line.

Version and capability data is a compatibility mechanism, never a source of trust or
authorization.

## Errors

`ErrInvalid` identifies a string or field that does not parse or validate.
`ErrUnsupported` identifies a layout version this build does not speak.
`ErrSignatureInvalid` identifies a signature that does not verify.
