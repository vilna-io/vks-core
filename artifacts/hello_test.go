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

func TestSignerHelloBodyRoundTripsAndVerifies(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	b, err := artifacts.NewSignerHelloBody(
		priv, testUUID(t, 1), testUUID(t, 2), []byte("nonce-0123456789abcdef"), 7, demoCreatedAtUnixMs)
	require.NoError(t, err)

	require.Equal(t, artifacts.SignerHelloBodyVersion, b.Version)
	require.Equal(t, protocol.SignerProtocolV2, b.ProtocolVersion)
	require.NoError(t, b.Verify(pub))
}

// TestSignerHelloBodyCoversFreshnessAndFencing: the hub nonce is what makes a
// recorded hello unusable on another connection, and the session generation
// is what fences an older stream. Neither may be rewritten after signing.
func TestSignerHelloBodyCoversFreshnessAndFencing(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	b, err := artifacts.NewSignerHelloBody(
		priv, testUUID(t, 1), testUUID(t, 2), []byte("nonce-0123456789abcdef"), 7, demoCreatedAtUnixMs)
	require.NoError(t, err)

	replayed := *b
	replayed.HubNonce = []byte("nonce-fedcba9876543210")
	require.ErrorIs(t, replayed.Verify(pub), artifacts.ErrSignatureInvalid)

	fenced := *b
	fenced.SessionGeneration = 6
	require.ErrorIs(t, fenced.Verify(pub), artifacts.ErrSignatureInvalid)

	foreign := *b
	foreign.ProtocolVersion++
	require.ErrorIs(t, foreign.Verify(pub), artifacts.ErrUnsupported)
}

func TestHelloBodiesRefuseProtocolV1(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	signerHello, err := artifacts.NewSignerHelloBody(
		priv, testUUID(t, 1), testUUID(t, 2), []byte("nonce-0123456789abcdef"), 7, demoCreatedAtUnixMs)
	require.NoError(t, err)
	signerHello.ProtocolVersion = protocol.SignerProtocolV1
	require.ErrorIs(t, signerHello.Verify(pub), artifacts.ErrUnsupported)

	hubHello, err := artifacts.NewHubHelloBody(
		priv, testUUID(t, 2), testUUID(t, 1), pub, []byte("nonce-0123456789abcdef"), demoCreatedAtUnixMs)
	require.NoError(t, err)
	hubHello.ProtocolVersion = protocol.SignerProtocolV1
	require.ErrorIs(t, hubHello.Verify(pub), artifacts.ErrUnsupported)
}

func TestHubHelloBodyRoundTripsAndVerifies(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)
	hubPub, _ := testKeypair(t)

	b, err := artifacts.NewHubHelloBody(
		priv, testUUID(t, 2), testUUID(t, 1), hubPub,
		[]byte("nonce-fedcba9876543210"), demoCreatedAtUnixMs)
	require.NoError(t, err)

	require.Equal(t, artifacts.HubHelloBodyVersion, b.Version)
	require.NoError(t, b.Verify(pub))

	misaddressed := *b
	misaddressed.SignerID = testUUID(t, 3)
	require.ErrorIs(t, misaddressed.Verify(pub), artifacts.ErrSignatureInvalid)

	substituted := *b
	substituted.HubIdentityPublicKey = pub
	require.ErrorIs(t, substituted.Verify(pub), artifacts.ErrSignatureInvalid)
}

// helloVectorFile mirrors testdata/vectors/hello.json.
type helloVectorFile struct {
	Warning     string             `json:"warning"`
	Note        string             `json:"note"`
	SignerHello signerHelloVecBody `json:"signer_hello_body"`
	HubHello    hubHelloVecBody    `json:"hub_hello_body"`
}

type signerHelloVecBody struct {
	Domain            string `json:"domain"`
	SeedHex           string `json:"seed_hex"`
	PublicKeyHex      string `json:"identity_public_key_hex"`
	Version           uint64 `json:"version"`
	ProtocolVersion   uint64 `json:"protocol_version"`
	SignerID          string `json:"signer_id"`
	HubID             string `json:"hub_id"`
	HubNonceHex       string `json:"hub_nonce_hex"`
	SessionGeneration uint64 `json:"session_generation"`
	SentAtUnixMs      int64  `json:"sent_at_unix_ms"`
	CanonicalHex      string `json:"canonical_hex"`
	SignatureHex      string `json:"identity_signature_hex"`
}

type hubHelloVecBody struct {
	Domain                  string `json:"domain"`
	SeedHex                 string `json:"seed_hex"`
	PublicKeyHex            string `json:"identity_public_key_hex"`
	Version                 uint64 `json:"version"`
	ProtocolVersion         uint64 `json:"protocol_version"`
	HubID                   string `json:"hub_id"`
	SignerID                string `json:"signer_id"`
	HubIdentityPublicKeyHex string `json:"hub_identity_public_key_hex"`
	NonceHex                string `json:"nonce_hex"`
	SentAtUnixMs            int64  `json:"sent_at_unix_ms"`
	CanonicalHex            string `json:"canonical_hex"`
	SignatureHex            string `json:"identity_signature_hex"`
}

// TestHelloVectorFileHasTwoRecords is the exact-count guard for hello.json.
func TestHelloVectorFileHasTwoRecords(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/hello.json")
	require.NoError(t, err)

	var generic map[string]json.RawMessage

	require.NoError(t, json.Unmarshal(raw, &generic))

	records := 0

	for key := range generic {
		if key == "warning" || key == "note" {
			continue
		}
		records++
	}

	require.Equal(t, 2, records)
}

func TestSignerHelloBodyVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	file := readHelloVector(t)
	rec := file.SignerHello

	require.Equal(t, "VKS_SIGNER_HELLO_V1", rec.Domain)
	require.Equal(t, artifacts.SignerHelloBodyVersion, rec.Version)
	require.Equal(t, uint64(protocol.SignerProtocolV2), rec.ProtocolVersion)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, rec.SeedHex))
	require.Equal(t, rec.PublicKeyHex, hex.EncodeToString(pub))

	got, err := artifacts.NewSignerHelloBody(
		priv, parseOptionalUUID(t, rec.SignerID), parseOptionalUUID(t, rec.HubID),
		mustDecodeHex(t, rec.HubNonceHex), rec.SessionGeneration, rec.SentAtUnixMs)
	require.NoError(t, err)

	require.Equal(t, rec.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, rec.SignatureHex, hex.EncodeToString(got.IdentitySignature))
	require.NoError(t, got.Verify(pub))
}

func TestHubHelloBodyVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	file := readHelloVector(t)
	rec := file.HubHello

	require.Equal(t, "VKS_HUB_HELLO_V1", rec.Domain)
	require.Equal(t, artifacts.HubHelloBodyVersion, rec.Version)
	require.Equal(t, uint64(protocol.SignerProtocolV2), rec.ProtocolVersion)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, rec.SeedHex))
	require.Equal(t, rec.PublicKeyHex, hex.EncodeToString(pub))

	got, err := artifacts.NewHubHelloBody(
		priv, parseOptionalUUID(t, rec.HubID), parseOptionalUUID(t, rec.SignerID),
		mustDecodeHex(t, rec.HubIdentityPublicKeyHex),
		mustDecodeHex(t, rec.NonceHex), rec.SentAtUnixMs)
	require.NoError(t, err)

	require.Equal(t, rec.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, rec.SignatureHex, hex.EncodeToString(got.IdentitySignature))
	require.NoError(t, got.Verify(pub))
}

func readHelloVector(t *testing.T) helloVectorFile {
	t.Helper()

	raw, err := os.ReadFile("../testdata/vectors/hello.json")
	require.NoError(t, err)

	var file helloVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))

	return file
}
