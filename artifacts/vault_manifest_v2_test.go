package artifacts_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

func TestVaultManifestV2ValidateAcceptsTheDemoVault(t *testing.T) {
	t.Parallel()

	require.NoError(t, demoVaultV2().Validate())
}

func TestVaultManifestV2ValidateRejects(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		mutate func(*artifacts.VaultManifest)
		want   error
	}{
		{"created at sequence 1", func(m *artifacts.VaultManifest) { m.Sequence = 1 }, artifacts.ErrInvalid},
		{"created with a previous hash", func(m *artifacts.VaultManifest) {
			m.PreviousVaultHash = demoVault().Hash()
		}, artifacts.ErrInvalid},
		{"replacement at sequence 0", func(m *artifacts.VaultManifest) {
			m.Change = artifacts.ChangeReplacement
		}, artifacts.ErrInvalid},
		{"replacement without previous hash", func(m *artifacts.VaultManifest) {
			m.Change, m.Sequence = artifacts.ChangeReplacement, 1
		}, artifacts.ErrInvalid},
		{"unknown change", func(m *artifacts.VaultManifest) { m.Change = "rotated" }, artifacts.ErrInvalid},
		{"sequence 64", func(m *artifacts.VaultManifest) {
			m.Change, m.Sequence, m.PreviousVaultHash = artifacts.ChangeReplacement, 64, demoVault().Hash()
		}, artifacts.ErrInvalid},
		{"uppercase previous hash", func(m *artifacts.VaultManifest) {
			m.Change, m.Sequence = artifacts.ChangeReplacement, 1
			m.PreviousVaultHash = strings.ToUpper(demoVault().Hash())
		}, artifacts.ErrInvalid},
		{"empty seat", func(m *artifacts.VaultManifest) { m.Participants[0].Seat = "" }, artifacts.ErrInvalid},
		{"repeated seat", func(m *artifacts.VaultManifest) {
			m.Participants[1].Seat = m.Participants[0].Seat
		}, artifacts.ErrInvalid},
		{"created with a signer seat", func(m *artifacts.VaultManifest) {
			m.Participants[0].Seat = artifacts.PartyName(m.Participants[0].SignerID)
		}, artifacts.ErrInvalid},
		{"nil vault id", func(m *artifacts.VaultManifest) { m.VaultID = uuid.Nil }, artifacts.ErrInvalid},
		{"window does not open", func(m *artifacts.VaultManifest) {
			m.ExpiresAtUnixMs = m.CreatedAtUnixMs
		}, artifacts.ErrInvalid},
		{"layout 3", func(m *artifacts.VaultManifest) { m.Version = 3 }, artifacts.ErrUnsupported},
	}

	for _, tc := range cases {
		m := demoVaultV2()
		tc.mutate(&m)
		require.ErrorIs(t, m.Validate(), tc.want, tc.name)
	}
}

func TestVaultManifestV2AcceptsTheLastAllowedSequence(t *testing.T) {
	t.Parallel()

	m := demoVaultV2()
	m.Change, m.Sequence, m.PreviousVaultHash = artifacts.ChangeReplacement, 63, demoVaultV2().Hash()
	require.NoError(t, m.Validate())
}

func TestVaultManifestV2AcceptsInheritedSignerSeatsOnlyInAReplacement(t *testing.T) {
	t.Parallel()

	vault := demoVaultV2()
	vault.Change, vault.Sequence, vault.PreviousVaultHash = artifacts.ChangeReplacement, 1, demoVault().Hash()

	for i := range vault.Participants {
		vault.Participants[i].Seat = artifacts.PartyName(vault.Participants[i].SignerID)
	}

	require.NoError(t, vault.Validate())
}

// TestVaultManifestV2RefusesMixedSeatForms keeps one version on one seat
// form: a replacement may keep derived seats or use seat names, never both.
func TestVaultManifestV2RefusesMixedSeatForms(t *testing.T) {
	t.Parallel()

	replacement := func(seat func(i int, p artifacts.Participant) string) artifacts.VaultManifest {
		vault := demoVaultV2()
		vault.Change, vault.Sequence, vault.PreviousVaultHash = artifacts.ChangeReplacement, 1, demoVault().Hash()

		for i := range vault.Participants {
			vault.Participants[i].Seat = seat(i, vault.Participants[i])
		}

		return vault
	}

	allSigner := replacement(func(_ int, p artifacts.Participant) string { return artifacts.PartyName(p.SignerID) })
	require.NoError(t, allSigner.Validate(), "all derived seats")

	allSeat := replacement(func(i int, _ artifacts.Participant) string { return demoSeat(byte(i + 1)) })
	require.NoError(t, allSeat.Validate(), "all seat names")

	mixed := replacement(func(i int, p artifacts.Participant) string {
		if i == 0 {
			return demoSeat(1)
		}

		return artifacts.PartyName(p.SignerID)
	})
	require.ErrorIs(t, mixed.Validate(), artifacts.ErrInvalid, "mixed seat forms")
}

// TestVaultManifestV2AcceptsANewHolderOnAnExistingSeat is the shape a
// replacement takes: one seat changes hands, the access rule names the new
// holder, and the version points at its predecessor.
func TestVaultManifestV2AcceptsANewHolderOnAnExistingSeat(t *testing.T) {
	t.Parallel()

	holder, _ := newHolder(t, 0x04)
	holder.Seat = demoSeat(3)

	vault := demoVaultV2()
	vault.Change, vault.Sequence, vault.PreviousVaultHash = artifacts.ChangeReplacement, 1, demoVaultV2().Hash()
	vault.Participants[2] = holder
	vault.AccessRule.Optional = []uuid.UUID{demoLimitsID(), holder.SignerID}

	require.NoError(t, vault.Validate())

	got, ok := vault.HolderOf(demoSeat(3))
	require.True(t, ok)
	require.Equal(t, holder, got)
}

func TestVaultManifestV1RejectsFormat2Fields(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(*artifacts.VaultManifest){
		"sequence": func(m *artifacts.VaultManifest) { m.Sequence = 1 },
		"previous": func(m *artifacts.VaultManifest) { m.PreviousVaultHash = demoVaultV2().Hash() },
		"change":   func(m *artifacts.VaultManifest) { m.Change = artifacts.ChangeCreated },
		"seat":     func(m *artifacts.VaultManifest) { m.Participants[0].Seat = demoSeat(1) },
	} {
		m := demoVault()
		mutate(&m)
		require.ErrorIs(t, m.Validate(), artifacts.ErrInvalid, name)
		require.Equal(t, demoVault().Hash(), m.Hash(), "%s: format-1 bytes must not encode format-2 fields", name)
	}
}

// TestVaultManifestV2HashCoversEveryNewField mutates one layout-2 field at a
// time and requires the hash to move.
func TestVaultManifestV2HashCoversEveryNewField(t *testing.T) {
	t.Parallel()

	cases := map[string]func(m *artifacts.VaultManifest){
		"sequence": func(m *artifacts.VaultManifest) { m.Sequence = 1 },
		"previous": func(m *artifacts.VaultManifest) { m.PreviousVaultHash = demoVault().Hash() },
		"change":   func(m *artifacts.VaultManifest) { m.Change = artifacts.ChangeReplacement },
		"seat":     func(m *artifacts.VaultManifest) { m.Participants[1].Seat = demoSeat(9) },
	}

	baseline := demoVaultV2().Hash()
	require.NotEqual(t, demoVault().Hash(), baseline, "layout 2 must not share a hash with layout 1")

	for name, mutate := range cases {
		m := demoVaultV2()
		mutate(&m)
		require.NotEqual(t, baseline, m.Hash(), "mutating %s left the vault hash unchanged", name)
	}
}

func TestVaultManifestV2DecodeRoundTrips(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]artifacts.VaultManifest{
		"created": demoVaultV2(),
		"replacement": func() artifacts.VaultManifest {
			m := demoVaultV2()
			m.Change, m.Sequence, m.PreviousVaultHash = artifacts.ChangeReplacement, 5, demoVault().Hash()

			return m
		}(),
	} {
		got, err := artifacts.DecodeVaultManifest(want.Canonical())
		require.NoError(t, err, name)
		require.Equal(t, hex.EncodeToString(want.Canonical()), hex.EncodeToString(got.Canonical()), name)
		require.Equal(t, want, *got, name)
		require.NoError(t, got.Validate(), name)
	}
}

func TestVaultManifestV2DecodeRejects(t *testing.T) {
	t.Parallel()

	valid := demoVaultV2().Canonical()

	_, err := artifacts.DecodeVaultManifest(valid[:len(valid)-1])
	require.ErrorIs(t, err, artifacts.ErrInvalid, "truncated")

	_, err = artifacts.DecodeVaultManifest(append(append([]byte(nil), valid...), 0x00))
	require.ErrorIs(t, err, artifacts.ErrInvalid, "trailing byte")

	_, err = artifacts.DecodeVaultManifest(vaultV2WithThreeFieldParticipants(demoVaultV2()))
	require.ErrorIs(t, err, artifacts.ErrInvalid, "a 3-field participant")

	foreign := demoVaultV2()
	foreign.Version = 3
	_, err = artifacts.DecodeVaultManifest(foreign.Canonical())
	require.ErrorIs(t, err, artifacts.ErrUnsupported, "layout 3")
}

// vaultV2WithThreeFieldParticipants encodes vault in layout-2 order but with
// layout-1 participants, which lack the seat.
func vaultV2WithThreeFieldParticipants(vault artifacts.VaultManifest) []byte {
	return canonical.New().
		Uint64(vault.Version).
		Bytes(vault.VaultID[:]).
		Uint64(vault.Sequence).
		String(vault.PreviousVaultHash).
		String(string(vault.Change)).
		Repeated(len(vault.Participants), func(i int, sub *canonical.Encoder) {
			participant := vault.Participants[i]
			sub.Nested(canonical.New().
				Bytes(participant.SignerID[:]).
				String(string(participant.IdentityKeyFingerprint)).
				String(string(participant.EncryptionKeyFingerprint)).
				Finish())
		}).
		Nested(vault.AccessRule.Canonical()).
		Int64(vault.CreatedAtUnixMs).
		Int64(vault.ExpiresAtUnixMs).
		Finish()
}

// vaultManifestV2VectorFile mirrors testdata/vectors/vault_manifest_v2.json.
type vaultManifestV2VectorFile struct {
	Note         string             `json:"note"`
	Manifest     vaultVecManifestV2 `json:"manifest"`
	CanonicalHex string             `json:"canonical_hex"`
	VaultHash    string             `json:"vault_hash"`
}

type vaultVecManifestV2 struct {
	Version           uint64               `json:"version"`
	VaultID           string               `json:"vault_id"`
	Sequence          uint64               `json:"sequence"`
	PreviousVaultHash string               `json:"previous_vault_hash"`
	Change            string               `json:"change"`
	Participants      []vaultVecPartifact2 `json:"participants"`
	AccessRule        vaultVecAccessRule   `json:"access_rule"`
	CreatedAtUnixMs   int64                `json:"created_at_unix_ms"`
	ExpiresAtUnixMs   int64                `json:"expires_at_unix_ms"`
}

type vaultVecPartifact2 struct {
	SignerID                 string `json:"signer_id"`
	Seat                     string `json:"seat"`
	IdentityKeyFingerprint   string `json:"identity_key_fingerprint"`
	EncryptionKeyFingerprint string `json:"encryption_key_fingerprint"`
}

// TestVaultManifestV2VectorFileReproducesTheEncoding rebuilds the layout-2
// demo vault from the recorded fields of vault_manifest_v2.json and checks
// the recorded bytes and hash against this package's encoding.
func TestVaultManifestV2VectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/vault_manifest_v2.json")
	require.NoError(t, err)

	var file vaultManifestV2VectorFile

	require.NoError(t, json.Unmarshal(raw, &file))

	rec := file.Manifest
	participants := make([]artifacts.Participant, len(rec.Participants))

	for i, p := range rec.Participants {
		participants[i] = artifacts.Participant{
			SignerID:                 uuid.MustParse(p.SignerID),
			Seat:                     p.Seat,
			IdentityKeyFingerprint:   identity.Fingerprint(p.IdentityKeyFingerprint),
			EncryptionKeyFingerprint: identity.Fingerprint(p.EncryptionKeyFingerprint),
		}
	}

	got := artifacts.VaultManifest{
		Version:           rec.Version,
		VaultID:           uuid.MustParse(rec.VaultID),
		Sequence:          rec.Sequence,
		PreviousVaultHash: rec.PreviousVaultHash,
		Change:            artifacts.ChangeKind(rec.Change),
		Participants:      participants,
		AccessRule: accessrule.Rule{
			Required:  parseIDs(t, rec.AccessRule.Required),
			Optional:  parseIDs(t, rec.AccessRule.Optional),
			Threshold: rec.AccessRule.Threshold,
		},
		CreatedAtUnixMs: rec.CreatedAtUnixMs,
		ExpiresAtUnixMs: rec.ExpiresAtUnixMs,
	}

	require.NoError(t, got.Validate())
	require.Equal(t, file.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, file.VaultHash, got.Hash())
	require.Equal(t, demoVaultV2().Hash(), got.Hash())
	require.Equal(t, demoVaultV2(), got)
}

// A layout-2 version names every key once: no fingerprint repeats across
// participants or across the two key kinds.
func TestVaultManifestV2RefusesAFingerprintReusedAcrossKinds(t *testing.T) {
	t.Parallel()

	first, _ := newHolder(t, 0x40)
	second, _ := newHolder(t, 0x41)

	cases := map[string]func(*artifacts.VaultManifest){
		"two newcomers sharing a fingerprint across kinds": func(m *artifacts.VaultManifest) {
			*m = replaceSeats(t, demoVaultV2(), map[string]byte{demoSeat(2): 0x40, demoSeat(3): 0x41})
			m.Participants[holderIndex(t, *m, demoSeat(3))].EncryptionKeyFingerprint = first.IdentityKeyFingerprint
		},
		"one participant's identity fingerprint as another's encryption fingerprint": func(m *artifacts.VaultManifest) {
			m.Participants[0].EncryptionKeyFingerprint = m.Participants[1].IdentityKeyFingerprint
		},
		"one participant's encryption fingerprint as another's identity fingerprint": func(m *artifacts.VaultManifest) {
			m.Participants[2].IdentityKeyFingerprint = second.EncryptionKeyFingerprint
			m.Participants[1].EncryptionKeyFingerprint = second.EncryptionKeyFingerprint
		},
		"one participant with the same value for both keys": func(m *artifacts.VaultManifest) {
			m.Participants[1].EncryptionKeyFingerprint = m.Participants[1].IdentityKeyFingerprint
		},
	}

	for name, mutate := range cases {
		vault := demoVaultV2()
		vault.Participants = append([]artifacts.Participant(nil), vault.Participants...)
		mutate(&vault)
		require.ErrorIs(t, vault.Validate(), artifacts.ErrInvalid, name)
	}

	require.NoError(t, demoVaultV2().Validate())
	require.NoError(t, replaceSeats(t, demoVaultV2(), map[string]byte{demoSeat(2): 0x40, demoSeat(3): 0x41}).Validate())
	require.NoError(t, vaultWithRule(t, 0, 5, 3).Validate())
}

// Layout 1 keeps its original roster check: fingerprints are distinct per
// kind only, so an existing vault with a coincidence across kinds still
// validates.
func TestVaultManifestV1KeepsPerKindFingerprintUniqueness(t *testing.T) {
	t.Parallel()

	vault := demoVault()
	vault.Participants = append([]artifacts.Participant(nil), vault.Participants...)
	vault.Participants[0].EncryptionKeyFingerprint = vault.Participants[1].IdentityKeyFingerprint
	vault.Participants[2].EncryptionKeyFingerprint = vault.Participants[2].IdentityKeyFingerprint
	require.NoError(t, vault.Validate())
}

func TestVaultManifestV2RequiresTheAccessRuleInCanonicalOrder(t *testing.T) {
	t.Parallel()

	unsortedOptional := demoVaultV2()
	unsortedOptional.AccessRule.Optional = []uuid.UUID{demoManagerID(), demoLimitsID()}

	unsortedRequired := vaultWithRule(t, 2, 1, 1)
	unsortedRequired.AccessRule.Required = []uuid.UUID{
		unsortedRequired.AccessRule.Required[1], unsortedRequired.AccessRule.Required[0],
	}

	for name, vault := range map[string]artifacts.VaultManifest{
		"optional": unsortedOptional,
		"required": unsortedRequired,
	} {
		require.ErrorIs(t, vault.Validate(), artifacts.ErrInvalid, name)

		sorted := vault
		sorted.AccessRule = vault.AccessRule.Canonicalize()
		require.NoError(t, sorted.Validate(), name)
		require.Equal(t, sorted.Hash(), vault.Hash(), "%s: one hash, and now one value", name)
	}
}

func TestVaultManifestV1KeepsAcceptingAnyAccessRuleOrder(t *testing.T) {
	t.Parallel()

	vault := demoVault()
	vault.AccessRule.Optional = []uuid.UUID{demoManagerID(), demoLimitsID()}
	require.NoError(t, vault.Validate())
	require.Equal(t, demoVault().Hash(), vault.Hash())
}
