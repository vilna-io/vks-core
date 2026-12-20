# support

Release versions and minor lines that a coordination hub and a signer node use
to talk about software versions.

## Contract

`ParseRelease` accepts only `MAJOR.MINOR.PATCH` in decimal: no leading zeros,
no `v` prefix, no pre-release or build suffix, no surrounding space, and each
number at most 999999. `Release.String` returns the same form. `Release.Compare`
and `Line.Compare` return -1, 0 or 1. `Release.Line` drops the patch number;
`Line.String` renders it as `MAJOR.MINOR`.

Version data is a compatibility mechanism, never a source of trust or
authorization.

## Errors

`ErrInvalid` identifies a string or field that does not parse or validate.
`ErrUnsupported` identifies a layout version this build does not speak.
`ErrSignatureInvalid` identifies a signature that does not verify.
