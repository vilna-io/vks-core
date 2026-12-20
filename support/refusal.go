package support

import (
	"bytes"
	"fmt"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// RefusalVersion is the only Refusal.Version this build produces and
// verifies.
const RefusalVersion uint64 = 1

// helloNonceSize is the length of the signer hello nonce a refusal answers.
const helloNonceSize = 32

// Refusal is a hub's signed answer to a signer hello it does not admit. It
// names the hello it answers by that hello's nonce, so it cannot be replayed
// against another connection attempt. It has no decoder: both sides rebuild
// it from the transport fields and check the signature.
type Refusal struct {
	Version           uint64
	HubID             uuid.UUID
	SignerID          uuid.UUID
	HelloNonce        []byte // the 32-byte nonce of the signer hello being refused
	MinimumRelease    Release
	Reason            Reason
	Detail            string
	SentAtUnixMs      int64
	IdentitySignature []byte
}

// NewRefusal builds a refusal at RefusalVersion and signs its canonical
// bytes under canonical.DomainSupportRefusal. It refuses a hello nonce that
// is not 32 bytes; ReasonNone, a reason longer than MaxReasonBytes and one
// that is not valid UTF-8; a minimum release that is the zero release or
// fails Validate; and a detail longer than MaxDetailBytes or not valid UTF-8.
// It does not check that the reason is one this build names. The refusal
// holds its own copy of helloNonce.
func NewRefusal(priv identity.PrivateKey, hubID, signerID uuid.UUID, helloNonce []byte,
	minimum Release, reason Reason, detail string, sentAtUnixMs int64,
) (*Refusal, error) {
	if len(helloNonce) != helloNonceSize {
		return nil, fmt.Errorf("%w: hello nonce has %d bytes, want %d", ErrInvalid, len(helloNonce), helloNonceSize)
	}

	if reason == ReasonNone {
		return nil, fmt.Errorf("%w: a refusal needs a reason", ErrInvalid)
	}

	if len(reason) > MaxReasonBytes {
		return nil, fmt.Errorf("%w: refusal reason is longer than %d bytes", ErrInvalid, MaxReasonBytes)
	}

	if !utf8.ValidString(string(reason)) {
		return nil, fmt.Errorf("%w: refusal reason is not valid UTF-8", ErrInvalid)
	}

	if minimum == (Release{Major: 0, Minor: 0, Patch: 0}) {
		return nil, fmt.Errorf("%w: refusal minimum release is 0.0.0", ErrInvalid)
	}

	err := minimum.Validate()
	if err != nil {
		return nil, fmt.Errorf("refusal minimum release: %w", err)
	}

	if len(detail) > MaxDetailBytes {
		return nil, fmt.Errorf("%w: refusal detail is longer than %d bytes", ErrInvalid, MaxDetailBytes)
	}

	if !utf8.ValidString(detail) {
		return nil, fmt.Errorf("%w: refusal detail is not valid UTF-8", ErrInvalid)
	}

	refusal := &Refusal{
		Version:           RefusalVersion,
		HubID:             hubID,
		SignerID:          signerID,
		HelloNonce:        bytes.Clone(helloNonce),
		MinimumRelease:    minimum,
		Reason:            reason,
		Detail:            detail,
		SentAtUnixMs:      sentAtUnixMs,
		IdentitySignature: nil,
	}

	sig, err := identity.Sign(priv, canonical.DomainSupportRefusal, refusal.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing refusal: %w", ErrInvalid, err)
	}

	refusal.IdentitySignature = sig

	return refusal, nil
}

// Canonical returns r's canonical encoding in declaration order, excluding
// IdentitySignature, which stands over these bytes. MinimumRelease is
// encoded as its MAJOR.MINOR.PATCH string and Reason as its string.
func (r *Refusal) Canonical() []byte {
	return canonical.New().
		Uint64(r.Version).
		Bytes(r.HubID[:]).
		Bytes(r.SignerID[:]).
		Bytes(r.HelloNonce).
		String(r.MinimumRelease.String()).
		String(string(r.Reason)).
		String(r.Detail).
		Int64(r.SentAtUnixMs).
		Finish()
}

// Verify checks, in order, the refusal version, that r answers the hello
// whose nonce is expectedHelloNonce, and r.IdentitySignature against
// r.Canonical() under pub.
func (r *Refusal) Verify(pub identity.PublicKey, expectedHelloNonce []byte) error {
	if r.Version != RefusalVersion {
		return fmt.Errorf("%w: refusal version %d, want %d", ErrUnsupported, r.Version, RefusalVersion)
	}

	// The nonce is public, so a constant-time comparison buys nothing.
	if !bytes.Equal(r.HelloNonce, expectedHelloNonce) {
		return fmt.Errorf("%w: refusal answers another hello nonce", ErrInvalid)
	}

	err := identity.Verify(pub, canonical.DomainSupportRefusal, r.Canonical(), r.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying refusal: %w", ErrSignatureInvalid, err)
	}

	return nil
}
