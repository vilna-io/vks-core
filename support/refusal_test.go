package support_test

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/support"
)

const helloNonceSize = 32

const (
	refusalHubIDString    = "6f1c2b0e-3d4a-4f5b-8c6d-7e8f9a0b1c2d"
	refusalSignerIDString = "0b8e7c6d-5a4f-4e3d-9c2b-1a0f9e8d7c6b"
)

func refusalHubID() uuid.UUID    { return uuid.MustParse(refusalHubIDString) }
func refusalSignerID() uuid.UUID { return uuid.MustParse(refusalSignerIDString) }

func helloNonce() []byte {
	return bytes.Repeat([]byte{0x5a}, helloNonceSize)
}

func signedFixtureRefusal(t *testing.T) (*support.Refusal, identity.PublicKey) {
	t.Helper()

	pub, priv := keypairFromSeed(t, hubSeed)

	refusal, err := support.NewRefusal(priv, refusalHubID(), refusalSignerID(), helloNonce(),
		release(t, "0.10.2"), support.ReasonPatchRequired, "0.10.2 fixes a signing bug", baseMs)
	require.NoError(t, err)

	return refusal, pub
}

// handBuiltRefusal is the refusal NewRefusal would build from these
// inputs, filled in without the constructor and left unsigned.
func handBuiltRefusal(nonce []byte, minimum support.Release, reason support.Reason, detail string) *support.Refusal {
	return &support.Refusal{
		Version:           support.RefusalVersion,
		HubID:             refusalHubID(),
		SignerID:          refusalSignerID(),
		HelloNonce:        nonce,
		MinimumRelease:    minimum,
		Reason:            reason,
		Detail:            detail,
		SentAtUnixMs:      baseMs,
		IdentitySignature: nil,
	}
}

func TestNewRefusalSignsAndVerifies(t *testing.T) {
	t.Parallel()

	refusal, pub := signedFixtureRefusal(t)
	require.Equal(t, support.RefusalVersion, refusal.Version)
	require.Equal(t, helloNonce(), refusal.HelloNonce)
	require.NoError(t, refusal.Verify(pub, helloNonce()))
}

func TestRefusalVerifyRefusesAnotherKey(t *testing.T) {
	t.Parallel()

	refusal, _ := signedFixtureRefusal(t)
	other, _ := keypairFromSeed(t, otherSeed)
	require.ErrorIs(t, refusal.Verify(other, helloNonce()), support.ErrSignatureInvalid)
}

func TestRefusalVerifyRefusesAnotherNonce(t *testing.T) {
	t.Parallel()

	refusal, pub := signedFixtureRefusal(t)

	other := helloNonce()
	other[helloNonceSize-1] ^= 1
	require.ErrorIs(t, refusal.Verify(pub, other), support.ErrInvalid)
	require.ErrorIs(t, refusal.Verify(pub, nil), support.ErrInvalid)
	require.ErrorIs(t, refusal.Verify(pub, helloNonce()[:helloNonceSize-1]), support.ErrInvalid)
}

func TestRefusalVerifyRefusesAnotherVersion(t *testing.T) {
	t.Parallel()

	refusal, pub := signedFixtureRefusal(t)
	refusal.Version = support.RefusalVersion + 1
	require.ErrorIs(t, refusal.Verify(pub, helloNonce()), support.ErrUnsupported)
}

// TestRefusalVerifyCoversEveryField changes one signed field at a time; the
// nonce is changed together with the expected nonce so that the signature
// is what refuses it.
func TestRefusalVerifyCoversEveryField(t *testing.T) {
	t.Parallel()

	cases := map[string]func(r *support.Refusal){
		"hub id":          func(r *support.Refusal) { r.HubID[15] ^= 1 },
		"signer id":       func(r *support.Refusal) { r.SignerID[15] ^= 1 },
		"hello nonce":     func(r *support.Refusal) { r.HelloNonce[0] ^= 1 },
		"minimum release": func(r *support.Refusal) { r.MinimumRelease.Patch++ },
		"reason":          func(r *support.Refusal) { r.Reason = support.ReasonLineExpired },
		"detail":          func(r *support.Refusal) { r.Detail += "!" },
		"sent at":         func(r *support.Refusal) { r.SentAtUnixMs ^= 1 },
		"signature":       func(r *support.Refusal) { r.IdentitySignature[0] ^= 1 },
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			refusal, pub := signedFixtureRefusal(t)
			mutate(refusal)
			require.ErrorIs(t, refusal.Verify(pub, refusal.HelloNonce), support.ErrSignatureInvalid)
		})
	}
}

func TestNewRefusalCopiesTheNonce(t *testing.T) {
	t.Parallel()

	_, priv := keypairFromSeed(t, hubSeed)
	nonce := helloNonce()

	refusal, err := support.NewRefusal(priv, refusalHubID(), refusalSignerID(), nonce,
		release(t, "0.10.2"), support.ReasonPatchRequired, "", baseMs)
	require.NoError(t, err)

	nonce[0] ^= 1
	require.Equal(t, helloNonce(), refusal.HelloNonce)
}

func TestNewRefusalRefusesBadInputs(t *testing.T) {
	t.Parallel()

	_, priv := keypairFromSeed(t, hubSeed)
	minimum := release(t, "0.10.2")

	type input struct {
		nonce  []byte
		reason support.Reason
		detail string
	}

	longDetail := strings.Repeat("x", support.MaxDetailBytes+1)
	cases := map[string]input{
		"nil nonce":             {nonce: nil, reason: support.ReasonLineUnknown},
		"short nonce":           {nonce: helloNonce()[:helloNonceSize-1], reason: support.ReasonLineUnknown},
		"long nonce":            {nonce: append(helloNonce(), 0), reason: support.ReasonLineUnknown},
		"no reason":             {nonce: helloNonce(), reason: support.ReasonNone},
		"detail over 256 bytes": {nonce: helloNonce(), reason: support.ReasonLineExpired, detail: longDetail},
		"detail over 256 bytes in 129 runes": {
			nonce: helloNonce(), reason: support.ReasonLineExpired, detail: strings.Repeat("é", 129),
		},
		"reason over 64 bytes": {
			nonce: helloNonce(), reason: support.Reason(strings.Repeat("x", support.MaxReasonBytes+1)),
		},
		"reason not UTF-8": {nonce: helloNonce(), reason: support.Reason("line_\xff")},
		"detail not UTF-8": {nonce: helloNonce(), reason: support.ReasonLineExpired, detail: "end \xff"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := support.NewRefusal(priv, refusalHubID(), refusalSignerID(), tc.nonce,
				minimum, tc.reason, tc.detail, baseMs)
			require.ErrorIs(t, err, support.ErrInvalid)

			hand := handBuiltRefusal(tc.nonce, minimum, tc.reason, tc.detail)
			require.ErrorIs(t, hand.Validate(), support.ErrInvalid)
		})
	}

	longest := strings.Repeat("x", support.MaxDetailBytes)
	_, err := support.NewRefusal(priv, refusalHubID(), refusalSignerID(), helloNonce(),
		minimum, support.ReasonLineExpired, longest, baseMs)
	require.NoError(t, err)
	require.NoError(t, handBuiltRefusal(helloNonce(), minimum, support.ReasonLineExpired, longest).Validate())

	// The vocabulary of reasons is open: any well-formed reason up to the
	// bound is accepted.
	open := support.Reason(strings.Repeat("x", support.MaxReasonBytes))
	_, err = support.NewRefusal(priv, refusalHubID(), refusalSignerID(), helloNonce(),
		minimum, open, "", baseMs)
	require.NoError(t, err)
	require.NoError(t, handBuiltRefusal(helloNonce(), minimum, open, "").Validate())

	_, err = support.NewRefusal(priv, refusalHubID(), refusalSignerID(), helloNonce(),
		support.Release{}, support.ReasonLineUnknown, "", baseMs)
	require.ErrorIs(t, err, support.ErrInvalid, "zero minimum release")
	require.ErrorIs(t, handBuiltRefusal(helloNonce(), support.Release{}, support.ReasonLineUnknown, "").Validate(),
		support.ErrInvalid, "zero minimum release")

	for _, bad := range []support.Release{
		{Major: support.MaxReleaseNumber + 1, Minor: 0, Patch: 0},
		{Major: 0, Minor: support.MaxReleaseNumber + 1, Patch: 0},
		{Major: 0, Minor: 10, Patch: support.MaxReleaseNumber + 1},
	} {
		_, err = support.NewRefusal(priv, refusalHubID(), refusalSignerID(), helloNonce(),
			bad, support.ReasonPatchRequired, "", baseMs)
		require.ErrorIs(t, err, support.ErrInvalid, "%s", bad)
		require.ErrorIs(t, handBuiltRefusal(helloNonce(), bad, support.ReasonPatchRequired, "").Validate(),
			support.ErrInvalid, "%s", bad)
	}
}

func TestRefusalValidateRefusesAnotherVersion(t *testing.T) {
	t.Parallel()

	for _, version := range []uint64{0, support.RefusalVersion + 1} {
		refusal := handBuiltRefusal(helloNonce(), release(t, "0.10.2"), support.ReasonPatchRequired, "")
		refusal.Version = version
		require.ErrorIs(t, refusal.Validate(), support.ErrUnsupported, "version %d", version)
	}
}

// TestRefusalExternalSignerReproducesTheVector: a refusal filled in by hand,
// validated and signed through a signing function reproduces the
// constructor's bytes and verifies.
func TestRefusalExternalSignerReproducesTheVector(t *testing.T) {
	t.Parallel()

	var file refusalVectorFile

	readVector(t, "support_refusal.json", &file)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, file.SeedHex))
	sign := func(domain canonical.Domain, message []byte) ([]byte, error) {
		return identity.Sign(priv, domain, message)
	}

	nonce := mustDecodeHex(t, file.HelloNonceHex)
	refusal := &support.Refusal{
		Version:           file.Version,
		HubID:             uuid.MustParse(file.HubID),
		SignerID:          uuid.MustParse(file.SignerID),
		HelloNonce:        nonce,
		MinimumRelease:    release(t, file.MinimumRelease),
		Reason:            support.Reason(file.Reason),
		Detail:            file.Detail,
		SentAtUnixMs:      file.SentAtUnixMs,
		IdentitySignature: nil,
	}
	require.NoError(t, refusal.Validate())

	sig, err := sign(canonical.DomainSupportRefusal, refusal.Canonical())
	require.NoError(t, err)

	refusal.IdentitySignature = sig

	require.Equal(t, file.CanonicalHex, hex.EncodeToString(refusal.Canonical()))
	require.Equal(t, file.SignatureHex, hex.EncodeToString(refusal.IdentitySignature))
	require.NoError(t, refusal.Verify(pub, nonce))
}

// refusalVectorFile mirrors testdata/vectors/support_refusal.json.
type refusalVectorFile struct {
	Domain         string `json:"domain"`
	SeedHex        string `json:"seed_hex"`
	PublicKeyHex   string `json:"identity_public_key_hex"`
	Version        uint64 `json:"version"`
	HubID          string `json:"hub_id"`
	SignerID       string `json:"signer_id"`
	HelloNonceHex  string `json:"hello_nonce_hex"`
	MinimumRelease string `json:"minimum_release"`
	Reason         string `json:"reason"`
	Detail         string `json:"detail"`
	SentAtUnixMs   int64  `json:"sent_at_unix_ms"`
	CanonicalHex   string `json:"canonical_hex"`
	SignatureHex   string `json:"identity_signature_hex"`
}

func TestRefusalVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	var file refusalVectorFile

	readVector(t, "support_refusal.json", &file)

	require.Equal(t, "VKS_SUPPORT_REFUSAL_V1", file.Domain)
	require.Equal(t, support.RefusalVersion, file.Version)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, file.SeedHex))
	require.Equal(t, file.PublicKeyHex, hex.EncodeToString(pub))

	nonce := mustDecodeHex(t, file.HelloNonceHex)

	got, err := support.NewRefusal(priv, uuid.MustParse(file.HubID), uuid.MustParse(file.SignerID),
		nonce, release(t, file.MinimumRelease), support.Reason(file.Reason), file.Detail, file.SentAtUnixMs)
	require.NoError(t, err)
	require.Equal(t, file.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, file.SignatureHex, hex.EncodeToString(got.IdentitySignature))
	require.NoError(t, got.Verify(pub, nonce))
}
