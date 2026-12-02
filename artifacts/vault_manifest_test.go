package artifacts_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"
)

func TestVaultManifestValidateAcceptsTheDemoVault(t *testing.T) {
	t.Parallel()

	require.NoError(t, demoVault().Validate())
}

func TestVaultManifestValidateRejects(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		mutate func(m *artifacts.VaultManifest)
		want   error
	}{
		"unsupported version": {
			mutate: func(m *artifacts.VaultManifest) { m.Version = 2 },
			want:   artifacts.ErrUnsupported,
		},
		"nil vault id": {
			mutate: func(m *artifacts.VaultManifest) { m.VaultID = uuid.Nil },
			want:   artifacts.ErrInvalid,
		},
		"too few participants": {
			mutate: func(m *artifacts.VaultManifest) { m.Participants = m.Participants[:1] },
			want:   artifacts.ErrInvalid,
		},
		"nil participant signer id": {
			mutate: func(m *artifacts.VaultManifest) { m.Participants[0].SignerID = uuid.Nil },
			want:   artifacts.ErrInvalid,
		},
		"repeated signer": {
			mutate: func(m *artifacts.VaultManifest) {
				m.Participants[1].SignerID = m.Participants[0].SignerID
			},
			want: artifacts.ErrInvalid,
		},
		"participants out of order": {
			mutate: func(m *artifacts.VaultManifest) {
				m.Participants[0], m.Participants[1] = m.Participants[1], m.Participants[0]
			},
			want: artifacts.ErrInvalid,
		},
		"repeated identity fingerprint": {
			mutate: func(m *artifacts.VaultManifest) {
				m.Participants[1].IdentityKeyFingerprint = m.Participants[0].IdentityKeyFingerprint
			},
			want: artifacts.ErrInvalid,
		},
		"repeated encryption fingerprint": {
			mutate: func(m *artifacts.VaultManifest) {
				m.Participants[2].EncryptionKeyFingerprint = m.Participants[0].EncryptionKeyFingerprint
			},
			want: artifacts.ErrInvalid,
		},
		"uppercase fingerprint hex": {
			mutate: func(m *artifacts.VaultManifest) {
				m.Participants[0].IdentityKeyFingerprint = identity.Fingerprint(
					"sha256:560105E9110F5D9A3DCABF1B2D0427AA3F833FC270294E99CE41C2797FA07157")
			},
			want: artifacts.ErrInvalid,
		},
		"fingerprint without prefix": {
			mutate: func(m *artifacts.VaultManifest) {
				m.Participants[0].EncryptionKeyFingerprint = identity.Fingerprint(
					"4d1b31e2f6e96b71aa193134cb3e466abe99dead5ce37d2d1d286c02c47f642c")
			},
			want: artifacts.ErrInvalid,
		},
		"access rule rejected": {
			mutate: func(m *artifacts.VaultManifest) { m.AccessRule.Threshold = 5 },
			want:   accessrule.ErrRuleInvalid,
		},
		"access rule does not cover a participant": {
			mutate: func(m *artifacts.VaultManifest) {
				m.AccessRule.Optional = m.AccessRule.Optional[:1]
			},
			want: accessrule.ErrRuleInvalid,
		},
		"window does not open": {
			mutate: func(m *artifacts.VaultManifest) { m.ExpiresAtUnixMs = m.CreatedAtUnixMs },
			want:   artifacts.ErrInvalid,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := demoVault()
			tc.mutate(&m)

			err := m.Validate()
			require.Error(t, err)
			require.ErrorIs(t, err, tc.want)
		})
	}
}

// TestVaultManifestHashCoversEveryField mutates one field at a time and
// requires the hash to move. A field the hash does not cover is a field a
// hostile hub may rewrite after the managers accepted it.
func TestVaultManifestHashCoversEveryField(t *testing.T) {
	t.Parallel()

	cases := map[string]func(m *artifacts.VaultManifest){
		"version":  func(m *artifacts.VaultManifest) { m.Version++ },
		"vault id": func(m *artifacts.VaultManifest) { m.VaultID = testUUID(t, 9) },
		"participant signer id": func(m *artifacts.VaultManifest) {
			m.Participants[2].SignerID = testUUID(t, 9)
		},
		"identity fingerprint": func(m *artifacts.VaultManifest) {
			m.Participants[0].IdentityKeyFingerprint = demoManagerIdentityFP
		},
		"encryption fingerprint": func(m *artifacts.VaultManifest) {
			m.Participants[1].EncryptionKeyFingerprint = demoOwnerEncryptionFP
		},
		"access rule threshold": func(m *artifacts.VaultManifest) { m.AccessRule.Threshold = 2 },
		"access rule required set": func(m *artifacts.VaultManifest) {
			m.AccessRule.Required = []uuid.UUID{demoLimitsID()}
		},
		"created_at":        func(m *artifacts.VaultManifest) { m.CreatedAtUnixMs-- },
		"expires_at":        func(m *artifacts.VaultManifest) { m.ExpiresAtUnixMs++ },
		"participant count": func(m *artifacts.VaultManifest) { m.Participants = m.Participants[:2] },
	}

	baseline := demoVault().Hash()

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := demoVault()
			m.Participants = append([]artifacts.Participant(nil), m.Participants...)
			mutate(&m)

			require.NotEqual(t, baseline, m.Hash(),
				"mutating %s left the vault hash unchanged: the field is outside the hash", name)
		})
	}
}

// TestVaultManifestHashIgnoresParticipantOrder is the other half of the same
// property: Canonical sorts a copy, so a caller's ordering cannot change the
// identity of a vault. Validate is what refuses the unsorted value itself.
func TestVaultManifestHashIgnoresParticipantOrder(t *testing.T) {
	t.Parallel()

	shuffled := demoVault()
	shuffled.Participants = []artifacts.Participant{
		demoVault().Participants[2], demoVault().Participants[0], demoVault().Participants[1],
	}

	require.Equal(t, demoVault().Hash(), shuffled.Hash())
	require.Error(t, shuffled.Validate())
}

func TestVaultManifestDecodeRoundTrips(t *testing.T) {
	t.Parallel()

	want := demoVault()

	got, err := artifacts.DecodeVaultManifest(want.Canonical())
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(want.Canonical()), hex.EncodeToString(got.Canonical()))
	require.Equal(t, want.Hash(), got.Hash())
	require.Equal(t, want.VaultID, got.VaultID)
	require.Len(t, got.Participants, len(want.Participants))
	require.NoError(t, got.Validate())
}

func TestVaultManifestDecodeRejects(t *testing.T) {
	t.Parallel()

	valid := demoVault().Canonical()

	t.Run("foreign version", func(t *testing.T) {
		t.Parallel()

		foreign := demoVault()
		foreign.Version = 2

		_, err := artifacts.DecodeVaultManifest(foreign.Canonical())
		require.ErrorIs(t, err, artifacts.ErrUnsupported)
	})

	t.Run("truncated", func(t *testing.T) {
		t.Parallel()

		_, err := artifacts.DecodeVaultManifest(valid[:len(valid)-1])
		require.ErrorIs(t, err, artifacts.ErrInvalid)
	})

	t.Run("trailing bytes", func(t *testing.T) {
		t.Parallel()

		_, err := artifacts.DecodeVaultManifest(append(append([]byte(nil), valid...), 0x00))
		require.ErrorIs(t, err, artifacts.ErrInvalid)
	})

	t.Run("empty", func(t *testing.T) {
		t.Parallel()

		_, err := artifacts.DecodeVaultManifest(nil)
		require.ErrorIs(t, err, artifacts.ErrInvalid)
	})
}

func TestPartyNameIsDerivedFromTheSignerID(t *testing.T) {
	t.Parallel()

	require.Equal(t, "urn:vks:signer:"+demoOwnerIDString, artifacts.PartyName(demoOwnerID()))
}

// vaultManifestVectorFile mirrors testdata/vectors/vault_manifest.json.
type vaultManifestVectorFile struct {
	Note         string           `json:"note"`
	Manifest     vaultVecManifest `json:"manifest"`
	CanonicalHex string           `json:"canonical_hex"`
	VaultHash    string           `json:"vault_hash"`
}

type vaultVecManifest struct {
	Version         uint64              `json:"version"`
	VaultID         string              `json:"vault_id"`
	Participants    []vaultVecPartifact `json:"participants"`
	AccessRule      vaultVecAccessRule  `json:"access_rule"`
	CreatedAtUnixMs int64               `json:"created_at_unix_ms"`
	ExpiresAtUnixMs int64               `json:"expires_at_unix_ms"`
}

type vaultVecPartifact struct {
	SignerID                 string `json:"signer_id"`
	IdentityKeyFingerprint   string `json:"identity_key_fingerprint"`
	EncryptionKeyFingerprint string `json:"encryption_key_fingerprint"`
}

type vaultVecAccessRule struct {
	Required  []string `json:"required"`
	Optional  []string `json:"optional"`
	Threshold int      `json:"threshold"`
}

// TestVectorFileReproducesTheEncoding reads
// testdata/vectors/vault_manifest.json, rebuilds the manifest from its
// recorded fields and checks the recorded canonical_hex and vault_hash
// against what this package produces. It rebuilds rather than parses: a
// vector that only decoded its own recorded bytes would be checking the
// decoder against the encoder, not either against the file.
func TestVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/vault_manifest.json")
	require.NoError(t, err)

	var file vaultManifestVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))

	got := vaultFromVector(t, file.Manifest)

	require.NoError(t, got.Validate())
	require.Equal(t, file.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, file.VaultHash, got.Hash())

	// The recorded fixture must be the one every other fixture in this
	// package uses, or the vector describes a vault nothing else references.
	require.Equal(t, demoVault().Hash(), got.Hash())
}

func vaultFromVector(t *testing.T, rec vaultVecManifest) artifacts.VaultManifest {
	t.Helper()

	participants := make([]artifacts.Participant, len(rec.Participants))
	for i, p := range rec.Participants {
		participants[i] = artifacts.Participant{
			SignerID:                 uuid.MustParse(p.SignerID),
			IdentityKeyFingerprint:   identity.Fingerprint(p.IdentityKeyFingerprint),
			EncryptionKeyFingerprint: identity.Fingerprint(p.EncryptionKeyFingerprint),
		}
	}

	return artifacts.VaultManifest{
		Version:      rec.Version,
		VaultID:      uuid.MustParse(rec.VaultID),
		Participants: participants,
		AccessRule: accessrule.Rule{
			Required:  parseIDs(t, rec.AccessRule.Required),
			Optional:  parseIDs(t, rec.AccessRule.Optional),
			Threshold: rec.AccessRule.Threshold,
		},
		CreatedAtUnixMs: rec.CreatedAtUnixMs,
		ExpiresAtUnixMs: rec.ExpiresAtUnixMs,
	}
}

func parseIDs(t *testing.T, values []string) []uuid.UUID {
	t.Helper()

	if len(values) == 0 {
		return nil
	}

	ids := make([]uuid.UUID, len(values))
	for i, value := range values {
		id, err := uuid.Parse(value)
		require.NoError(t, err)
		ids[i] = id
	}

	return ids
}
