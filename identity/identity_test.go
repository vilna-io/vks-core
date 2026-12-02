package identity_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

func TestSignVerifyRoundTrip(t *testing.T) {
	t.Parallel()

	pub, priv, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	body := canonical.New().String("payload").Finish()

	sig, err := identity.Sign(priv, canonical.DomainVaultAcceptance, body)
	require.NoError(t, err)

	err = identity.Verify(pub, canonical.DomainVaultAcceptance, body, sig)
	require.NoError(t, err,
		"verify: %v", err)
}

// TestPrivateKeyNeverLeaksItsBytes is Important 4 of the final fix wave: a
// named []byte cannot opt out of fmt or encoding/json by declining to
// implement their interfaces -- it is precisely the absence of a String
// method that makes %v print the raw bytes, and encoding/json base64-encodes
// an unadorned []byte with no error at all. PrivateKey now implements
// String, GoString and MarshalJSON on purpose, safely, to hold the property
// the package doc comment claims.
func TestPrivateKeyNeverLeaksItsBytes(t *testing.T) {
	t.Parallel()

	_, priv, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	const want = "identity.PrivateKey(redacted)"
	for _, format := range []string{"%v", "%s", "%#v"} {
		got := fmt.Sprintf(format, priv)
		require.Equal(t, want, got,
			"fmt.Sprintf(%q, priv) = %q, want the fixed redaction %q, not the key's bytes",
			format, got, want)
	}

	_, err = json.Marshal(priv)
	require.Error(t, err,
		"json.Marshal(priv) succeeded; a PrivateKey must never serialise")

	// A struct that merely embeds a PrivateKey field must fail the same way
	// -- MarshalJSON has to actually run for the field, not be bypassed by
	// the surrounding struct's own default marshalling.
	type wrapper struct {
		Name string              `json:"name"`
		Key  identity.PrivateKey `json:"key"`
	}
	_, err = json.Marshal(wrapper{Name: "owner", Key: priv})
	require.Error(t, err,
		"json.Marshal of a struct embedding PrivateKey succeeded; the key must never serialise")
}

// A signature over one artifact type must not verify as another. Without this,
// an attestation could be replayed as an acceptance.
func TestSignatureDoesNotCrossDomains(t *testing.T) {
	t.Parallel()

	pub, priv, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	body := canonical.New().String("payload").Finish()

	sig, err := identity.Sign(priv, canonical.DomainVaultAcceptance, body)
	require.NoError(t, err)

	err = identity.Verify(pub, canonical.DomainDKGAttestation, body, sig)
	require.Error(t, err,
		"a manifest-acceptance signature verified as a DKG attestation")
}

func TestFingerprintIsStableAndPrefixed(t *testing.T) {
	t.Parallel()

	pub, _, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	fp := pub.Fingerprint()
	require.False(t, len(fp) != len("sha256:")+64 || fp[:7] != "sha256:",
		"bad fingerprint shape: %q", fp)
	require.Equal(t, pub.Fingerprint(), fp,
		"fingerprint is not stable across calls")
}

func TestVerifyRejectsWrongKey(t *testing.T) {
	t.Parallel()

	_, priv, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	other, _, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	body := canonical.New().String("payload").Finish()

	sig, err := identity.Sign(priv, canonical.DomainAuditEvent, body)
	require.NoError(t, err)

	err = identity.Verify(other, canonical.DomainAuditEvent, body, sig)
	require.Error(t, err,
		"verify accepted a signature made by a different key")
}

// Reject malformed lengths and uninitialized all-zero keys at validation.
func TestPublicKeyValidRejectsMalformedKeys(t *testing.T) {
	t.Parallel()

	cases := map[string]identity.PublicKey{
		"wrong length": {0x01, 0x02, 0x03},
		"all-zero":     make(identity.PublicKey, ed25519.PublicKeySize),
	}

	for name, pub := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := pub.Valid()
			require.Error(t, err,
				"Valid() accepted a %s key", name)
		})
	}

	valid, _, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	err = valid.Valid()
	require.NoError(t, err,
		"Valid() rejected a well-formed generated key: %v", err)
}

type identityVectorFile struct {
	Warning      string `json:"warning"`
	SeedHex      string `json:"seed_hex"`
	PublicKeyHex string `json:"public_key_hex"`
	Fingerprint  string `json:"fingerprint"`
	BodyHex      string `json:"body_hex"`
	Domain       string `json:"domain"`
	SignatureHex string `json:"signature_hex"`
}

// TestVectorFileReproducesTheEncoding reads testdata/vectors/identity.json,
// re-derives the key pair from its recorded (test-only, deterministic) seed,
// and checks the recorded public key, fingerprint and signature against what
// this package produces. Without this test the vector file is a comment
// nobody checks, not a check.
func TestVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/identity.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file identityVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)

	seed, err := hex.DecodeString(file.SeedHex)
	require.NoError(t, err,
		"decoding seed_hex: %v", err)

	edPriv := ed25519.NewKeyFromSeed(seed)
	edPub, ok := edPriv.Public().(ed25519.PublicKey)
	require.True(t, ok,
		"ed25519.PrivateKey.Public() did not return an ed25519.PublicKey")

	pub := identity.PublicKey(edPub)
	priv := identity.PrivateKey(edPriv)
	require.Equal(t, file.PublicKeyHex, hex.EncodeToString(pub),
		"public key mismatch\n got %s\nwant %s", hex.EncodeToString(pub), file.PublicKeyHex)

	gotFingerprint := pub.Fingerprint()
	require.Equal(t, file.Fingerprint, string(gotFingerprint),
		"fingerprint mismatch\n got %s\nwant %s", gotFingerprint, file.Fingerprint)

	body, err := hex.DecodeString(file.BodyHex)
	require.NoError(t, err,
		"decoding body_hex: %v", err)

	gotSig, err := identity.Sign(priv, canonical.Domain(file.Domain), body)
	require.NoError(t, err,
		"Sign: %v", err)
	require.Equal(t, file.SignatureHex, hex.EncodeToString(gotSig),
		"signature mismatch\n got %s\nwant %s", hex.EncodeToString(gotSig), file.SignatureHex)

	wantSig, err := hex.DecodeString(file.SignatureHex)
	require.NoError(t, err,
		"decoding signature_hex: %v", err)

	err = identity.Verify(pub, canonical.Domain(file.Domain), body, wantSig)
	require.NoError(t, err,
		"Verify: %v", err)
}
