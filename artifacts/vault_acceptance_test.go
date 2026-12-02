package artifacts_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
)

func TestVaultAcceptanceSignsAndVerifies(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	a, err := artifacts.NewVaultAcceptance(
		priv, demoVault().Hash(), demoOwnerID(), artifacts.DecisionAccepted, demoCreatedAtUnixMs)
	require.NoError(t, err)
	require.Equal(t, artifacts.VaultAcceptanceVersion, a.Version)
	require.NoError(t, a.Verify(pub))
	require.NoError(t, a.Validate())
}

// TestVaultAcceptanceDoesNotVerifyUnderAnotherVaultHash is the hostile value
// the acceptance exists to refuse: a hub that points a manager's genuine
// "accepted" at a different roster. The signature stands over the hash, so
// rewriting the hash breaks it.
func TestVaultAcceptanceDoesNotVerifyUnderAnotherVaultHash(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	other := demoVault()
	other.Participants = other.Participants[:2]
	other.AccessRule.Optional = []uuid.UUID{demoLimitsID()}

	a, err := artifacts.NewVaultAcceptance(
		priv, demoVault().Hash(), demoOwnerID(), artifacts.DecisionAccepted, demoCreatedAtUnixMs)
	require.NoError(t, err)

	a.VaultHash = other.Hash()
	require.ErrorIs(t, a.Verify(pub), artifacts.ErrSignatureInvalid)
}

// TestVaultAcceptanceRejectionCannotBecomeAnAcceptance is the second hostile
// value: flipping the decision inside a signed acceptance.
func TestVaultAcceptanceRejectionCannotBecomeAnAcceptance(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	a, err := artifacts.NewVaultAcceptance(
		priv, demoVault().Hash(), demoOwnerID(), artifacts.DecisionRejected, demoCreatedAtUnixMs)
	require.NoError(t, err)
	require.NoError(t, a.Verify(pub))

	a.Decision = artifacts.DecisionAccepted
	require.ErrorIs(t, a.Verify(pub), artifacts.ErrSignatureInvalid)
}

func TestVaultAcceptanceValidateRejects(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		mutate func(a *artifacts.VaultAcceptance)
		want   error
	}{
		"unsupported version": {
			mutate: func(a *artifacts.VaultAcceptance) { a.Version = 2 },
			want:   artifacts.ErrUnsupported,
		},
		"nil signer id": {
			mutate: func(a *artifacts.VaultAcceptance) { a.SignerID = uuid.Nil },
			want:   artifacts.ErrInvalid,
		},
		"malformed vault hash": {
			mutate: func(a *artifacts.VaultAcceptance) { a.VaultHash = "sha256:zz" },
			want:   artifacts.ErrInvalid,
		},
		"unknown decision": {
			mutate: func(a *artifacts.VaultAcceptance) { a.Decision = "maybe" },
			want:   artifacts.ErrInvalid,
		},
		"uppercase decision": {
			mutate: func(a *artifacts.VaultAcceptance) { a.Decision = "ACCEPTED" },
			want:   artifacts.ErrInvalid,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, priv := testKeypair(t)

			a, err := artifacts.NewVaultAcceptance(
				priv, demoVault().Hash(), demoOwnerID(), artifacts.DecisionAccepted, demoCreatedAtUnixMs)
			require.NoError(t, err)

			tc.mutate(a)
			require.ErrorIs(t, a.Validate(), tc.want)
		})
	}
}

func TestVaultAcceptanceDecodeRoundTrips(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	want, err := artifacts.NewVaultAcceptance(
		priv, demoVault().Hash(), demoManagerID(), artifacts.DecisionRejected, demoCreatedAtUnixMs)
	require.NoError(t, err)

	got, err := artifacts.DecodeVaultAcceptance(want.Canonical())
	require.NoError(t, err)
	require.Nil(t, got.IdentitySignature,
		"the signature stands over these bytes and cannot be inside them")

	got.IdentitySignature = want.IdentitySignature
	require.Equal(t, want, got)
	require.NoError(t, got.Verify(pub))
}

func TestVaultAcceptanceDecodeRejects(t *testing.T) {
	t.Parallel()

	_, priv := testKeypair(t)

	a, err := artifacts.NewVaultAcceptance(
		priv, demoVault().Hash(), demoOwnerID(), artifacts.DecisionAccepted, demoCreatedAtUnixMs)
	require.NoError(t, err)

	valid := a.Canonical()

	foreign := *a
	foreign.Version = 2

	_, err = artifacts.DecodeVaultAcceptance(foreign.Canonical())
	require.ErrorIs(t, err, artifacts.ErrUnsupported)

	_, err = artifacts.DecodeVaultAcceptance(valid[:len(valid)-2])
	require.ErrorIs(t, err, artifacts.ErrInvalid)

	_, err = artifacts.DecodeVaultAcceptance(append(append([]byte(nil), valid...), 0x00))
	require.ErrorIs(t, err, artifacts.ErrInvalid)
}

// vaultAcceptanceVectorFile mirrors testdata/vectors/vault_acceptance.json.
type vaultAcceptanceVectorFile struct {
	Warning      string                 `json:"warning"`
	Note         string                 `json:"note"`
	Domain       string                 `json:"domain"`
	SeedHex      string                 `json:"seed_hex"`
	PublicKeyHex string                 `json:"public_key_hex"`
	Acceptance   vaultVecAcceptanceBody `json:"acceptance"`
	CanonicalHex string                 `json:"canonical_hex"`
	SignatureHex string                 `json:"identity_signature_hex"`
}

type vaultVecAcceptanceBody struct {
	Version         uint64 `json:"version"`
	VaultHash       string `json:"vault_hash"`
	SignerID        string `json:"signer_id"`
	Decision        string `json:"decision"`
	DecidedAtUnixMs int64  `json:"decided_at_unix_ms"`
}

func TestVaultAcceptanceVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/vault_acceptance.json")
	require.NoError(t, err)

	var file vaultAcceptanceVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))

	pub, priv := keypairFromSeed(t, mustSeedByte(t, file.SeedHex))
	require.Equal(t, file.PublicKeyHex, hex.EncodeToString(pub))

	got, err := artifacts.NewVaultAcceptance(
		priv, file.Acceptance.VaultHash, uuid.MustParse(file.Acceptance.SignerID),
		artifacts.Decision(file.Acceptance.Decision), file.Acceptance.DecidedAtUnixMs)
	require.NoError(t, err)

	require.Equal(t, artifacts.VaultAcceptanceVersion, file.Acceptance.Version)
	require.Equal(t, file.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, file.SignatureHex, hex.EncodeToString(got.IdentitySignature))
	require.NoError(t, got.Verify(pub))
	require.Equal(t, demoVault().Hash(), file.Acceptance.VaultHash,
		"the vector accepts a vault no other fixture in this package describes")
}

// mustSeedByte reads a vector's recorded seed, which is one byte repeated
// thirty-two times (keypairFromSeed's shape), and returns that byte. A seed
// with more than one distinct byte is a vector this helper cannot rebuild,
// and saying so is better than silently using its first byte.
func mustSeedByte(t *testing.T, seedHex string) byte {
	t.Helper()

	seed, err := hex.DecodeString(seedHex)
	require.NoError(t, err)
	require.Len(t, seed, 32)

	for _, b := range seed {
		require.Equal(t, seed[0], b,
			"the recorded seed is not one repeated byte, which is the only shape this test rebuilds")
	}

	return seed[0]
}
