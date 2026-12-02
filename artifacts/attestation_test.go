package artifacts_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"
)

// ecdsaProfile is the key profile of the demo account's suite. Every
// DKGAttestation.Verify in this file passes it explicitly, because the
// attestation does not carry its suite.
func ecdsaProfile(t *testing.T) keyprofile.Profile {
	t.Helper()

	profile, ok := keyprofile.For(protocol.SuiteCBMPCEcdsaMPACv1)
	require.True(t, ok)

	return profile
}

// dkgAttestationFor builds and signs a DKG attestation for signerID under a
// freshly generated identity key, describing a successful DKG over the demo
// account manifest.
func dkgAttestationFor(t *testing.T, signerID uuid.UUID) (*artifacts.DKGAttestation, identity.PublicKey) {
	t.Helper()

	pub, priv := testKeypair(t)

	a, err := artifacts.NewDKGAttestation(priv, artifacts.DKGAttestation{
		AccountID:           demoAccountID(),
		AccountManifestHash: demoAccountManifest().Hash(),
		KeyEpoch:            0,
		AttemptID:           demoAttemptID(),
		PublicKey:           freshAccountPub(t),
		Address:             demoAddress,
		SignerID:            signerID,
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
	})
	require.NoError(t, err)

	return a, pub
}

func TestDKGAttestationSignsAndVerifies(t *testing.T) {
	t.Parallel()

	a, pub := dkgAttestationFor(t, demoOwnerID())

	require.Equal(t, artifacts.DKGAttestationVersion, a.Version)
	require.Equal(t, pub, a.IdentityPublicKey,
		"the constructor derives the embedded key from the signing key")
	require.NoError(t, a.Verify(pub, ecdsaProfile(t)))
}

// TestDKGAttestationVerifyRefusesAHostileAttestedKey is the check the profile
// parameter exists for: a compressed encoding of the very same point is not
// the encoding an account's key is stored and hashed in, so it is refused.
func TestDKGAttestationVerifyRefusesAHostileAttestedKey(t *testing.T) {
	t.Parallel()

	_, priv := testKeypair(t)

	compressed := mustDecodeHex(t,
		"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")

	a, err := artifacts.NewDKGAttestation(priv, artifacts.DKGAttestation{
		AccountID:           demoAccountID(),
		AccountManifestHash: demoAccountManifest().Hash(),
		AttemptID:           demoAttemptID(),
		PublicKey:           compressed,
		Address:             demoAddress,
		SignerID:            demoOwnerID(),
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
	})
	require.NoError(t, err)

	require.ErrorIs(t, a.Verify(a.IdentityPublicKey, ecdsaProfile(t)), artifacts.ErrInvalid)
}

func TestDKGAttestationVerifyRejects(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		mutate func(a *artifacts.DKGAttestation)
		want   error
	}{
		"foreign version": {
			mutate: func(a *artifacts.DKGAttestation) { a.Version = 2 },
			want:   artifacts.ErrUnsupported,
		},
		"nil signer id": {
			mutate: func(a *artifacts.DKGAttestation) { a.SignerID = uuid.Nil },
			want:   artifacts.ErrInvalid,
		},
		"nil account id": {
			mutate: func(a *artifacts.DKGAttestation) { a.AccountID = uuid.Nil },
			want:   artifacts.ErrInvalid,
		},
		"nil attempt id": {
			mutate: func(a *artifacts.DKGAttestation) { a.AttemptID = uuid.Nil },
			want:   artifacts.ErrInvalid,
		},
		"malformed manifest hash": {
			mutate: func(a *artifacts.DKGAttestation) { a.AccountManifestHash = "nope" },
			want:   artifacts.ErrInvalid,
		},
		"address rewritten after signing": {
			mutate: func(a *artifacts.DKGAttestation) { a.Address = "0x0000000000000000000000000000000000000000" },
			want:   artifacts.ErrSignatureInvalid,
		},
		"key epoch rewritten after signing": {
			mutate: func(a *artifacts.DKGAttestation) { a.KeyEpoch++ },
			want:   artifacts.ErrSignatureInvalid,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			a, pub := dkgAttestationFor(t, demoOwnerID())
			tc.mutate(a)

			require.ErrorIs(t, a.Verify(pub, ecdsaProfile(t)), tc.want)
		})
	}
}

func TestDKGAttestationVerifyNeedsAProfile(t *testing.T) {
	t.Parallel()

	a, pub := dkgAttestationFor(t, demoOwnerID())

	require.ErrorIs(t, a.Verify(pub, nil), artifacts.ErrUnsupported)
}

func TestAgreeOn(t *testing.T) {
	t.Parallel()

	t.Run("empty and single agree vacuously", func(t *testing.T) {
		t.Parallel()

		field, ok := artifacts.AgreeOn(nil)
		require.True(t, ok)
		require.Empty(t, field)

		one, _ := dkgAttestationFor(t, demoOwnerID())
		field, ok = artifacts.AgreeOn([]*artifacts.DKGAttestation{one})
		require.True(t, ok)
		require.Empty(t, field)
	})

	t.Run("nil element is a disagreement, not a panic", func(t *testing.T) {
		t.Parallel()

		one, _ := dkgAttestationFor(t, demoOwnerID())
		field, ok := artifacts.AgreeOn([]*artifacts.DKGAttestation{one, nil})
		require.False(t, ok)
		require.Equal(t, "nil attestation", field)
	})

	t.Run("signer id is not compared", func(t *testing.T) {
		t.Parallel()

		a, _ := dkgAttestationFor(t, demoOwnerID())
		b, _ := dkgAttestationFor(t, demoLimitsID())

		field, ok := artifacts.AgreeOn([]*artifacts.DKGAttestation{a, b})
		require.True(t, ok, "attestations disagreed on %s", field)
	})

	cases := map[string]struct {
		mutate func(a *artifacts.DKGAttestation)
		field  string
	}{
		"account_id": {func(a *artifacts.DKGAttestation) { a.AccountID = testUUID(t, 8) }, "account_id"},
		"account_manifest_hash": {
			func(a *artifacts.DKGAttestation) { a.AccountManifestHash = demoVault().Hash() },
			"account_manifest_hash",
		},
		"key_epoch":  {func(a *artifacts.DKGAttestation) { a.KeyEpoch++ }, "key_epoch"},
		"attempt_id": {func(a *artifacts.DKGAttestation) { a.AttemptID = testUUID(t, 8) }, "attempt_id"},
		"public_key": {func(a *artifacts.DKGAttestation) { a.PublicKey[1] ^= 0xff }, "public_key"},
		"address":    {func(a *artifacts.DKGAttestation) { a.Address = "0x1" }, "address"},
	}

	for name, tc := range cases {
		t.Run("disagreement on "+name, func(t *testing.T) {
			t.Parallel()

			a, _ := dkgAttestationFor(t, demoOwnerID())
			b, _ := dkgAttestationFor(t, demoLimitsID())
			tc.mutate(b)

			field, ok := artifacts.AgreeOn([]*artifacts.DKGAttestation{a, b})
			require.False(t, ok)
			require.Equal(t, tc.field, field)
		})
	}
}

func TestDKGAttestationDecodeRoundTrips(t *testing.T) {
	t.Parallel()

	want, pub := dkgAttestationFor(t, demoManagerID())

	got, err := artifacts.DecodeDKGAttestation(want.Canonical())
	require.NoError(t, err)
	require.Nil(t, got.IdentitySignature)

	got.IdentitySignature = want.IdentitySignature
	require.Equal(t, want, got)
	require.NoError(t, got.Verify(pub, ecdsaProfile(t)))
}

func TestDKGAttestationDecodeRejects(t *testing.T) {
	t.Parallel()

	a, _ := dkgAttestationFor(t, demoOwnerID())
	valid := a.Canonical()

	foreign := *a
	foreign.Version = 2

	_, err := artifacts.DecodeDKGAttestation(foreign.Canonical())
	require.ErrorIs(t, err, artifacts.ErrUnsupported)

	_, err = artifacts.DecodeDKGAttestation(valid[:len(valid)-4])
	require.ErrorIs(t, err, artifacts.ErrInvalid)

	_, err = artifacts.DecodeDKGAttestation(append(append([]byte(nil), valid...), 0x00))
	require.ErrorIs(t, err, artifacts.ErrInvalid)
}

// attestationVectorFile mirrors testdata/vectors/attestation.json, which
// carries exactly two records: the DKG attestation and the activation
// attestation. The activation challenge has a file of its own.
type attestationVectorFile struct {
	Warning        string                         `json:"warning"`
	Note           string                         `json:"note"`
	DKGAttestation dkgAttestationVectorRecord     `json:"dkg_attestation"`
	Activation     activationAttestationVecRecord `json:"activation_attestation"`
}

type dkgAttestationVectorRecord struct {
	Domain              string `json:"domain"`
	SeedHex             string `json:"seed_hex"`
	PublicKeyHex        string `json:"identity_public_key_hex"`
	Version             uint64 `json:"version"`
	AccountID           string `json:"account_id"`
	AccountManifestHash string `json:"account_manifest_hash"`
	KeyEpoch            uint64 `json:"key_epoch"`
	AttemptID           string `json:"attempt_id"`
	AccountPublicKeyHex string `json:"public_key_hex"`
	Address             string `json:"address"`
	SignerID            string `json:"signer_id"`
	CreatedAtUnixMs     int64  `json:"created_at_unix_ms"`
	CanonicalHex        string `json:"canonical_hex"`
	SignatureHex        string `json:"identity_signature_hex"`
}

// TestAttestationVectorFileHasTwoRecords is the exact-count guard: a record
// added to the file without a test that rebuilds it would sit there unread.
func TestAttestationVectorFileHasTwoRecords(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/attestation.json")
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

	require.Equal(t, 2, records,
		"attestation.json holds one DKG attestation and one activation attestation")
}

func TestDKGAttestationVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/attestation.json")
	require.NoError(t, err)

	var file attestationVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))

	rec := file.DKGAttestation
	require.Equal(t, "VKS_DKG_ATTESTATION_V1", rec.Domain)
	require.Equal(t, artifacts.DKGAttestationVersion, rec.Version)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, rec.SeedHex))
	require.Equal(t, rec.PublicKeyHex, hex.EncodeToString(pub))

	got, err := artifacts.NewDKGAttestation(priv, artifacts.DKGAttestation{
		AccountID:           uuid.MustParse(rec.AccountID),
		AccountManifestHash: rec.AccountManifestHash,
		KeyEpoch:            rec.KeyEpoch,
		AttemptID:           uuid.MustParse(rec.AttemptID),
		PublicKey:           mustDecodeHex(t, rec.AccountPublicKeyHex),
		Address:             rec.Address,
		SignerID:            uuid.MustParse(rec.SignerID),
		CreatedAtUnixMs:     rec.CreatedAtUnixMs,
	})
	require.NoError(t, err)

	require.Equal(t, rec.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, rec.SignatureHex, hex.EncodeToString(got.IdentitySignature))
	require.NoError(t, got.Verify(pub, ecdsaProfile(t)))
	require.Equal(t, demoAccountManifest().Hash(), rec.AccountManifestHash,
		"the vector attests an account manifest no other fixture here describes")
}
