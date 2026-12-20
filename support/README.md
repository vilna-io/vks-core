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

Version and capability data is a compatibility mechanism, never a source of trust or
authorization.

## Errors

`ErrInvalid` identifies a string or field that does not parse or validate.
`ErrUnsupported` identifies a layout version this build does not speak.
`ErrSignatureInvalid` identifies a signature that does not verify.
