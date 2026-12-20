package artifacts_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"
)

// demoEncryptionPublicKey is a 32-byte stand-in X25519 key: this package
// never verifies an encryption key, only signs over its bytes.
func demoEncryptionPublicKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0x40 + i)
	}

	return key
}

func TestEnrollmentChallengeRoundTripsAndVerifies(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	bundle, err := artifacts.NewEnrollmentChallenge(
		priv, testUUID(t, 1), testUUID(t, 2), []byte("challenge-0123456789abcdef"),
		pub, demoEncryptionPublicKey(), demoCreatedAtUnixMs)
	require.NoError(t, err)

	require.Equal(t, artifacts.EnrollmentChallengeVersion, bundle.Version)
	require.Equal(t, protocol.SignerProtocolV2, bundle.ProtocolVersion)
	require.NoError(t, bundle.Verify(pub))
}

func TestEnrollmentChallengeRefusesProtocolV1(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	bundle, err := artifacts.NewEnrollmentChallenge(
		priv, testUUID(t, 1), testUUID(t, 2), []byte("challenge-0123456789abcdef"),
		pub, demoEncryptionPublicKey(), demoCreatedAtUnixMs)
	require.NoError(t, err)

	bundle.ProtocolVersion = protocol.SignerProtocolV1 //nolint:staticcheck // proves the refused protocol is refused
	require.ErrorIs(t, bundle.Verify(pub), artifacts.ErrUnsupported)
}

// TestEnrollmentChallengeBindsBothKeysInOneSignature is why the artifact
// exists: whoever relays the pairing exchange must not be able to swap either
// key after the signer signed.
func TestEnrollmentChallengeBindsBothKeysInOneSignature(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)
	other, _ := testKeypair(t)

	bundle, err := artifacts.NewEnrollmentChallenge(
		priv, testUUID(t, 1), testUUID(t, 2), []byte("challenge-0123456789abcdef"),
		pub, demoEncryptionPublicKey(), demoCreatedAtUnixMs)
	require.NoError(t, err)

	swappedIdentity := *bundle
	swappedIdentity.IdentityPublicKey = other
	require.ErrorIs(t, swappedIdentity.Verify(pub), artifacts.ErrSignatureInvalid)

	swappedEncryption := *bundle
	swappedEncryption.EncryptionPublicKey = make([]byte, 32)
	require.ErrorIs(t, swappedEncryption.Verify(pub), artifacts.ErrSignatureInvalid)

	rewrittenChallenge := *bundle
	rewrittenChallenge.Challenge = []byte("challenge-fedcba9876543210")
	require.ErrorIs(t, rewrittenChallenge.Verify(pub), artifacts.ErrSignatureInvalid)

	foreign := *bundle
	foreign.ProtocolVersion++
	require.ErrorIs(t, foreign.Verify(pub), artifacts.ErrUnsupported)
}

// enrollmentChallengeVectorFile mirrors
// testdata/vectors/enrollment_challenge.json.
type enrollmentChallengeVectorFile struct {
	Warning             string              `json:"warning"`
	Note                string              `json:"note"`
	Domain              string              `json:"domain"`
	SeedHex             string              `json:"seed_hex"`
	IdentityPublicKey   string              `json:"identity_public_key_hex"`
	EnrollmentChallenge enrollmentVecBundle `json:"enrollment_challenge"`
	CanonicalHex        string              `json:"canonical_hex"`
	SignatureHex        string              `json:"identity_signature_hex"`
}

type enrollmentVecBundle struct {
	Version             uint64 `json:"version"`
	ProtocolVersion     uint64 `json:"protocol_version"`
	SignerID            string `json:"signer_id"`
	HubID               string `json:"hub_id"`
	ChallengeHex        string `json:"challenge_hex"`
	EncryptionPublicKey string `json:"encryption_public_key_hex"`
	SignedAtUnixMs      int64  `json:"signed_at_unix_ms"`
}

func TestEnrollmentChallengeVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/enrollment_challenge.json")
	require.NoError(t, err)

	var file enrollmentChallengeVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))
	require.Equal(t, "VKS_ENROLLMENT_CHALLENGE_V1", file.Domain)
	require.Equal(t, artifacts.EnrollmentChallengeVersion, file.EnrollmentChallenge.Version)
	require.Equal(t, uint64(protocol.SignerProtocolV2), file.EnrollmentChallenge.ProtocolVersion)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, file.SeedHex))
	require.Equal(t, file.IdentityPublicKey, hex.EncodeToString(pub))

	got, err := artifacts.NewEnrollmentChallenge(
		priv,
		parseOptionalUUID(t, file.EnrollmentChallenge.SignerID),
		parseOptionalUUID(t, file.EnrollmentChallenge.HubID),
		mustDecodeHex(t, file.EnrollmentChallenge.ChallengeHex),
		pub,
		mustDecodeHex(t, file.EnrollmentChallenge.EncryptionPublicKey),
		file.EnrollmentChallenge.SignedAtUnixMs,
	)
	require.NoError(t, err)

	require.Equal(t, file.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, file.SignatureHex, hex.EncodeToString(got.IdentitySignature))
	require.NoError(t, got.Verify(pub))
}
