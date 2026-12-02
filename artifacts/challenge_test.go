package artifacts_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// demoActivationNonce is the fixed 32-byte nonce every activation fixture in
// this package uses.
func demoActivationNonce() []byte {
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}

	return nonce
}

func demoActivationChallenge(t *testing.T) *artifacts.ActivationChallenge {
	t.Helper()

	return &artifacts.ActivationChallenge{
		Version:             artifacts.ActivationChallengeVersion,
		AccountID:           demoAccountID(),
		AccountManifestHash: demoAccountManifest().Hash(),
		KeyEpoch:            0,
		AttemptID:           demoActivationAttemptID(),
		PublicKey:           freshAccountPub(t),
		Nonce:               demoActivationNonce(),
	}
}

func TestActivationChallengeValidateAcceptsTheDemoChallenge(t *testing.T) {
	t.Parallel()

	c := demoActivationChallenge(t)
	require.NoError(t, c.Validate(ecdsaProfile(t)))
}

func TestActivationChallengeValidateRejects(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		mutate func(c *artifacts.ActivationChallenge)
		want   error
	}{
		"foreign version": {
			mutate: func(c *artifacts.ActivationChallenge) { c.Version = 2 },
			want:   artifacts.ErrUnsupported,
		},
		"nil account id": {
			mutate: func(c *artifacts.ActivationChallenge) { c.AccountID = uuid.Nil },
			want:   artifacts.ErrInvalid,
		},
		"nil attempt id": {
			mutate: func(c *artifacts.ActivationChallenge) { c.AttemptID = uuid.Nil },
			want:   artifacts.ErrInvalid,
		},
		"malformed manifest hash": {
			mutate: func(c *artifacts.ActivationChallenge) { c.AccountManifestHash = "sha256:" },
			want:   artifacts.ErrInvalid,
		},
		"compressed public key of the same point": {
			mutate: func(c *artifacts.ActivationChallenge) {
				c.PublicKey = mustDecodeHex(t,
					"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
			},
			want: artifacts.ErrInvalid,
		},
		"public key off the curve": {
			mutate: func(c *artifacts.ActivationChallenge) { c.PublicKey[40] ^= 0x01 },
			want:   artifacts.ErrInvalid,
		},
		"short nonce": {
			mutate: func(c *artifacts.ActivationChallenge) { c.Nonce = c.Nonce[:31] },
			want:   artifacts.ErrInvalid,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := demoActivationChallenge(t)
			tc.mutate(c)

			require.ErrorIs(t, c.Validate(ecdsaProfile(t)), tc.want)
		})
	}
}

func TestActivationChallengeValidateNeedsAProfile(t *testing.T) {
	t.Parallel()

	c := demoActivationChallenge(t)
	require.ErrorIs(t, c.Validate(nil), artifacts.ErrUnsupported)
}

// TestActivationChallengeDigestAndHashAgree keeps the two formulations of one
// value from drifting: a producer of ChallengeHash must build from Hash, not
// from its own formatting of Digest.
func TestActivationChallengeDigestAndHashAgree(t *testing.T) {
	t.Parallel()

	c := demoActivationChallenge(t)
	digest := c.Digest()

	require.Equal(t, "sha256:"+hex.EncodeToString(digest[:]), c.Hash())
	require.Equal(t, canonical.Hash(canonical.DomainActivationChallenge, c.Canonical()), digest)
}

// TestActivationChallengeNonceMakesEachChallengeSingleUse: without the nonce
// in the digest, an old activation attestation would prove a self-test that
// never happened.
func TestActivationChallengeNonceMakesEachChallengeSingleUse(t *testing.T) {
	t.Parallel()

	first := demoActivationChallenge(t)
	second := demoActivationChallenge(t)
	second.Nonce[0] ^= 0xff

	require.NotEqual(t, first.Hash(), second.Hash())
}

func TestActivationChallengeDecodeRoundTrips(t *testing.T) {
	t.Parallel()

	want := demoActivationChallenge(t)

	got, err := artifacts.DecodeActivationChallenge(want.Canonical())
	require.NoError(t, err)
	require.Equal(t, want, got)
	require.Equal(t, want.Hash(), got.Hash())
}

func TestActivationChallengeDecodeRejects(t *testing.T) {
	t.Parallel()

	valid := demoActivationChallenge(t).Canonical()

	foreign := demoActivationChallenge(t)
	foreign.Version = 2

	_, err := artifacts.DecodeActivationChallenge(foreign.Canonical())
	require.ErrorIs(t, err, artifacts.ErrUnsupported)

	_, err = artifacts.DecodeActivationChallenge(valid[:len(valid)-5])
	require.ErrorIs(t, err, artifacts.ErrInvalid)

	_, err = artifacts.DecodeActivationChallenge(append(append([]byte(nil), valid...), 0x00))
	require.ErrorIs(t, err, artifacts.ErrInvalid)
}

// activationAttestationFor builds and signs an activation attestation for
// signerID over the demo challenge and the given quorum.
func activationAttestationFor(
	t *testing.T, signerID uuid.UUID, quorum []uuid.UUID, challengeHash string,
) (*artifacts.ActivationAttestation, identity.PublicKey) {
	t.Helper()

	pub, priv := testKeypair(t)

	a, err := artifacts.NewActivationAttestation(priv, artifacts.ActivationAttestation{
		SignerID:            signerID,
		AccountID:           demoAccountID(),
		AccountManifestHash: demoAccountManifest().Hash(),
		KeyEpoch:            0,
		AttemptID:           demoActivationAttemptID(),
		ChallengeHash:       challengeHash,
		QuorumSignerIDs:     quorum,
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
	})
	require.NoError(t, err)

	return a, pub
}

func TestActivationAttestationSignsAndVerifies(t *testing.T) {
	t.Parallel()

	quorum := []uuid.UUID{demoOwnerID(), demoLimitsID()}
	a, pub := activationAttestationFor(t, demoOwnerID(), quorum, demoActivationChallenge(t).Hash())

	require.Equal(t, artifacts.ActivationAttestationVersion, a.Version)
	require.NoError(t, a.Verify(pub))
}

// TestActivationAttestationQuorumOrderDoesNotChangeTheSignature: Canonical
// sorts a copy, so a hub cannot invalidate a genuine attestation by
// reordering the quorum it names, nor forge a different one by doing so.
func TestActivationAttestationQuorumOrderDoesNotChangeTheSignature(t *testing.T) {
	t.Parallel()

	hash := demoActivationChallenge(t).Hash()
	a, pub := activationAttestationFor(
		t, demoOwnerID(), []uuid.UUID{demoOwnerID(), demoLimitsID()}, hash)

	a.QuorumSignerIDs = []uuid.UUID{demoLimitsID(), demoOwnerID()}
	require.NoError(t, a.Verify(pub))

	a.QuorumSignerIDs = []uuid.UUID{demoLimitsID(), demoManagerID()}
	require.ErrorIs(t, a.Verify(pub), artifacts.ErrSignatureInvalid)
}

func TestActivationAttestationVerifyRejects(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		mutate func(a *artifacts.ActivationAttestation)
		want   error
	}{
		"foreign version": {
			mutate: func(a *artifacts.ActivationAttestation) { a.Version = 2 },
			want:   artifacts.ErrUnsupported,
		},
		"nil signer id": {
			mutate: func(a *artifacts.ActivationAttestation) { a.SignerID = uuid.Nil },
			want:   artifacts.ErrInvalid,
		},
		"nil attempt id": {
			mutate: func(a *artifacts.ActivationAttestation) { a.AttemptID = uuid.Nil },
			want:   artifacts.ErrInvalid,
		},
		"challenge hash rewritten after signing": {
			mutate: func(a *artifacts.ActivationAttestation) {
				a.ChallengeHash = "sha256:" + "00000000000000000000000000000000" +
					"00000000000000000000000000000000"
			},
			want: artifacts.ErrSignatureInvalid,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			a, pub := activationAttestationFor(
				t, demoOwnerID(), []uuid.UUID{demoOwnerID(), demoLimitsID()},
				demoActivationChallenge(t).Hash())
			tc.mutate(a)

			require.ErrorIs(t, a.Verify(pub), tc.want)
		})
	}
}

func TestActivationAttestationDecodeRoundTrips(t *testing.T) {
	t.Parallel()

	want, pub := activationAttestationFor(
		t, demoLimitsID(), []uuid.UUID{demoOwnerID(), demoLimitsID()},
		demoActivationChallenge(t).Hash())

	got, err := artifacts.DecodeActivationAttestation(want.Canonical())
	require.NoError(t, err)
	require.Nil(t, got.IdentitySignature)

	got.IdentitySignature = want.IdentitySignature
	require.NoError(t, got.Verify(pub))
	require.Equal(t, want.ChallengeHash, got.ChallengeHash)
	require.Equal(t, want.AccountID, got.AccountID)
	require.Len(t, got.QuorumSignerIDs, 2)
}

func TestActivationAttestationDecodeRejectsAForeignVersion(t *testing.T) {
	t.Parallel()

	a, _ := activationAttestationFor(
		t, demoOwnerID(), []uuid.UUID{demoOwnerID(), demoLimitsID()},
		demoActivationChallenge(t).Hash())
	a.Version = 2

	_, err := artifacts.DecodeActivationAttestation(a.Canonical())
	require.ErrorIs(t, err, artifacts.ErrUnsupported)
}

// activationChallengeVectorFile mirrors
// testdata/vectors/activation_challenge.json.
type activationChallengeVectorFile struct {
	Note         string                 `json:"note"`
	Domain       string                 `json:"domain"`
	Challenge    activationVecChallenge `json:"challenge"`
	CanonicalHex string                 `json:"canonical_hex"`
	Hash         string                 `json:"hash"`
}

type activationVecChallenge struct {
	Version             uint64 `json:"version"`
	AccountID           string `json:"account_id"`
	AccountManifestHash string `json:"account_manifest_hash"`
	KeyEpoch            uint64 `json:"key_epoch"`
	AttemptID           string `json:"attempt_id"`
	PublicKeyHex        string `json:"public_key_hex"`
	NonceHex            string `json:"nonce_hex"`
}

func TestActivationChallengeVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/activation_challenge.json")
	require.NoError(t, err)

	var file activationChallengeVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))
	require.Equal(t, "VKS_ACTIVATION_CHALLENGE_V1", file.Domain)

	got := &artifacts.ActivationChallenge{
		Version:             file.Challenge.Version,
		AccountID:           uuid.MustParse(file.Challenge.AccountID),
		AccountManifestHash: file.Challenge.AccountManifestHash,
		KeyEpoch:            file.Challenge.KeyEpoch,
		AttemptID:           uuid.MustParse(file.Challenge.AttemptID),
		PublicKey:           mustDecodeHex(t, file.Challenge.PublicKeyHex),
		Nonce:               mustDecodeHex(t, file.Challenge.NonceHex),
	}

	require.NoError(t, got.Validate(ecdsaProfile(t)))
	require.Equal(t, file.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, file.Hash, got.Hash())
	require.Equal(t, demoActivationChallenge(t), got,
		"the vector has drifted from the fixture every other test here uses")
}

// activationAttestationVecRecord mirrors the "activation_attestation" record
// of testdata/vectors/attestation.json.
type activationAttestationVecRecord struct {
	Domain              string   `json:"domain"`
	SeedHex             string   `json:"seed_hex"`
	PublicKeyHex        string   `json:"identity_public_key_hex"`
	Version             uint64   `json:"version"`
	SignerID            string   `json:"signer_id"`
	AccountID           string   `json:"account_id"`
	AccountManifestHash string   `json:"account_manifest_hash"`
	KeyEpoch            uint64   `json:"key_epoch"`
	AttemptID           string   `json:"attempt_id"`
	ChallengeHash       string   `json:"challenge_hash"`
	QuorumSignerIDs     []string `json:"quorum_signer_ids"`
	CreatedAtUnixMs     int64    `json:"created_at_unix_ms"`
	CanonicalHex        string   `json:"canonical_hex"`
	SignatureHex        string   `json:"identity_signature_hex"`
}

func TestActivationAttestationVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/attestation.json")
	require.NoError(t, err)

	var file attestationVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))

	rec := file.Activation
	require.Equal(t, "VKS_ACTIVATION_ATTESTATION_V1", rec.Domain)
	require.Equal(t, artifacts.ActivationAttestationVersion, rec.Version)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, rec.SeedHex))
	require.Equal(t, rec.PublicKeyHex, hex.EncodeToString(pub))

	got, err := artifacts.NewActivationAttestation(priv, artifacts.ActivationAttestation{
		SignerID:            uuid.MustParse(rec.SignerID),
		AccountID:           uuid.MustParse(rec.AccountID),
		AccountManifestHash: rec.AccountManifestHash,
		KeyEpoch:            rec.KeyEpoch,
		AttemptID:           uuid.MustParse(rec.AttemptID),
		ChallengeHash:       rec.ChallengeHash,
		QuorumSignerIDs:     parseIDs(t, rec.QuorumSignerIDs),
		CreatedAtUnixMs:     rec.CreatedAtUnixMs,
	})
	require.NoError(t, err)

	require.Equal(t, rec.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, rec.SignatureHex, hex.EncodeToString(got.IdentitySignature))
	require.NoError(t, got.Verify(pub))
	require.Equal(t, demoActivationChallenge(t).Hash(), rec.ChallengeHash,
		"the vector answers a challenge no other fixture here describes")
}
