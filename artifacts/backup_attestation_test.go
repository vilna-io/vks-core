package artifacts_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// demoRoundBackups are the two copies of the demo round: the owner's on
// seat 1 and the limits signer's on seat 2, ascending by seat.
func demoRoundBackups(t *testing.T) []artifacts.BackupRef {
	t.Helper()

	return []artifacts.BackupRef{
		{Seat: demoSeat(1), BackupHash: demoShareBackup(t, demoOwnerID(), demoSeat(1)).Hash()},
		{Seat: demoSeat(2), BackupHash: demoShareBackup(t, demoLimitsID(), demoSeat(2)).Hash()},
	}
}

// demoBackupAttestationFields is signer's unsigned attestation that it
// verified the two copies of the demo round.
func demoBackupAttestationFields(t *testing.T, signer uuid.UUID) artifacts.BackupAttestation {
	t.Helper()

	return artifacts.BackupAttestation{
		Version:           0,
		VaultID:           demoVaultID(),
		AccountID:         demoAccountID(),
		VaultHash:         demoVaultV2().Hash(),
		KeySetHash:        demoKeySetHash(t),
		RoundID:           demoRoundID(),
		SignerID:          signer,
		Backups:           demoRoundBackups(t),
		CreatedAtUnixMs:   demoCreatedAtUnixMs,
		IdentitySignature: nil,
	}
}

// demoBackupAttestation is demoBackupAttestationFields signed with signer's
// demo identity key.
func demoBackupAttestation(t *testing.T, signer uuid.UUID) *artifacts.BackupAttestation {
	t.Helper()

	a, err := artifacts.NewBackupAttestation(
		demoSignerPrivateKeys(t)[signer], demoBackupAttestationFields(t, signer))
	require.NoError(t, err)

	return a
}

// resignBackupAttestation signs a's canonical bytes under the backup
// attestation domain with priv, without validating anything.
func resignBackupAttestation(t *testing.T, a *artifacts.BackupAttestation, priv identity.PrivateKey) {
	t.Helper()

	sig, err := identity.Sign(priv, canonical.DomainBackupAttestation, a.Canonical())
	require.NoError(t, err)

	a.IdentitySignature = sig
}

// backupRefs returns n copies on seats 1..n, each with a distinct hash.
func backupRefs(n int) []artifacts.BackupRef {
	refs := make([]artifacts.BackupRef, 0, n)
	for i := range n {
		refs = append(refs, artifacts.BackupRef{
			Seat:       demoSeat(byte(i + 1)),
			BackupHash: "sha256:" + hex.EncodeToString(bytes.Repeat([]byte{byte(i + 1)}, 32)),
		})
	}

	return refs
}

func TestBackupAttestationVerifies(t *testing.T) {
	t.Parallel()

	ownerPub, ownerPriv := keypairFromSeed(t, demoOwnerSeed)

	a := demoBackupAttestation(t, demoOwnerID())
	require.Equal(t, artifacts.BackupAttestationVersion, a.Version)
	require.NoError(t, a.Verify(ownerPub))

	for name, backups := range map[string][]artifacts.BackupRef{
		"one copy":           backupRefs(1),
		"as many as a vault": backupRefs(5),
	} {
		fields := demoBackupAttestationFields(t, demoOwnerID())
		fields.Backups = backups

		got, err := artifacts.NewBackupAttestation(ownerPriv, fields)
		require.NoError(t, err, name)
		require.NoError(t, got.Verify(ownerPub), name)
	}

	limitsPub, _ := keypairFromSeed(t, demoLimitsSeed)
	require.ErrorIs(t, a.Verify(limitsPub), artifacts.ErrSignatureInvalid, "another key")

	corrupted := *a
	corrupted.IdentitySignature = bytes.Clone(a.IdentitySignature)
	corrupted.IdentitySignature[0] ^= 0xff
	require.ErrorIs(t, corrupted.Verify(ownerPub), artifacts.ErrSignatureInvalid, "corrupted signature")
}

func TestBackupAttestationRejects(t *testing.T) {
	t.Parallel()

	ownerPub, ownerPriv := keypairFromSeed(t, demoOwnerSeed)

	for name, mutate := range map[string]func(*artifacts.BackupAttestation){
		"no backups":    func(a *artifacts.BackupAttestation) { a.Backups = nil },
		"six backups":   func(a *artifacts.BackupAttestation) { a.Backups = backupRefs(6) },
		"unsorted":      func(a *artifacts.BackupAttestation) { slices.Reverse(a.Backups) },
		"duplicate":     func(a *artifacts.BackupAttestation) { a.Backups[1].Seat = a.Backups[0].Seat },
		"bad hash":      func(a *artifacts.BackupAttestation) { a.Backups[0].BackupHash = upperHash(a.Backups[0].BackupHash) },
		"empty hash":    func(a *artifacts.BackupAttestation) { a.Backups[1].BackupHash = "" },
		"bad seat":      func(a *artifacts.BackupAttestation) { a.Backups[0].Seat = "party1" },
		"nil round":     func(a *artifacts.BackupAttestation) { a.RoundID = uuid.Nil },
		"nil vault":     func(a *artifacts.BackupAttestation) { a.VaultID = uuid.Nil },
		"nil account":   func(a *artifacts.BackupAttestation) { a.AccountID = uuid.Nil },
		"nil signer":    func(a *artifacts.BackupAttestation) { a.SignerID = uuid.Nil },
		"vault hash":    func(a *artifacts.BackupAttestation) { a.VaultHash = "sha256:" },
		"key-set hash":  func(a *artifacts.BackupAttestation) { a.KeySetHash = upperHash(a.KeySetHash) },
		"empty backups": func(a *artifacts.BackupAttestation) { a.Backups = []artifacts.BackupRef{} },
	} {
		fields := demoBackupAttestationFields(t, demoOwnerID())
		mutate(&fields)

		got, err := artifacts.NewBackupAttestation(ownerPriv, fields)
		require.ErrorIs(t, err, artifacts.ErrInvalid, name)
		require.Nil(t, got, name)

		fields.Version = artifacts.BackupAttestationVersion
		resignBackupAttestation(t, &fields, ownerPriv)
		require.ErrorIs(t, fields.Verify(ownerPub), artifacts.ErrInvalid, name)
		require.NotErrorIs(t, fields.Verify(ownerPub), artifacts.ErrSignatureInvalid, name)
	}

	layout := *demoBackupAttestation(t, demoOwnerID())
	layout.Version = 2
	resignBackupAttestation(t, &layout, ownerPriv)
	require.ErrorIs(t, layout.Verify(ownerPub), artifacts.ErrUnsupported, "another layout")

	var none *artifacts.BackupAttestation
	require.ErrorIs(t, none.Verify(ownerPub), artifacts.ErrInvalid, "nil attestation")
}

func TestBackupAttestationSignatureCoversEveryField(t *testing.T) {
	t.Parallel()

	ownerPub, _ := keypairFromSeed(t, demoOwnerSeed)
	signed := demoBackupAttestation(t, demoOwnerID())

	flips := map[string]func(*artifacts.BackupAttestation){
		"vault_id":           func(a *artifacts.BackupAttestation) { a.VaultID = testUUID(t, 0x71) },
		"account_id":         func(a *artifacts.BackupAttestation) { a.AccountID = testUUID(t, 0x72) },
		"vault_hash":         func(a *artifacts.BackupAttestation) { a.VaultHash = demoVault().Hash() },
		"key_set_hash":       func(a *artifacts.BackupAttestation) { a.KeySetHash = demoVault().Hash() },
		"round_id":           func(a *artifacts.BackupAttestation) { a.RoundID = testUUID(t, 0x73) },
		"signer_id":          func(a *artifacts.BackupAttestation) { a.SignerID = demoLimitsID() },
		"backup seat":        func(a *artifacts.BackupAttestation) { a.Backups[1].Seat = demoSeat(3) },
		"backup hash":        func(a *artifacts.BackupAttestation) { a.Backups[0].BackupHash = demoVault().Hash() },
		"backups":            func(a *artifacts.BackupAttestation) { a.Backups = a.Backups[:1] },
		"created_at_unix_ms": func(a *artifacts.BackupAttestation) { a.CreatedAtUnixMs++ },
	}

	for name, flip := range flips {
		a := *signed
		a.Backups = slices.Clone(signed.Backups)
		flip(&a)
		require.NotEqual(t, signed.Canonical(), a.Canonical(), name)
		require.ErrorIs(t, a.Verify(ownerPub), artifacts.ErrSignatureInvalid, name)
	}

	layout := *signed
	layout.Version = 2
	require.NotEqual(t, signed.Canonical(), layout.Canonical(), "version")
}

func TestBackupAttestationDecodeRoundTrips(t *testing.T) {
	t.Parallel()

	ownerPub, ownerPriv := keypairFromSeed(t, demoOwnerSeed)

	five := demoBackupAttestationFields(t, demoOwnerID())
	five.Backups = backupRefs(5)

	full, err := artifacts.NewBackupAttestation(ownerPriv, five)
	require.NoError(t, err)

	for _, a := range []*artifacts.BackupAttestation{demoBackupAttestation(t, demoOwnerID()), full} {
		raw := a.Canonical()

		got, err := artifacts.DecodeBackupAttestation(raw)
		require.NoError(t, err)
		require.Nil(t, got.IdentitySignature)
		require.Equal(t, raw, got.Canonical())

		got.IdentitySignature = a.IdentitySignature
		require.Equal(t, a, got)
		require.NoError(t, got.Verify(ownerPub))

		for i := range raw {
			raw[i] = 0
		}

		require.Equal(t, a.Canonical(), got.Canonical(), "the decoded value owns its bytes")
	}

	valid := demoBackupAttestation(t, demoOwnerID()).Canonical()

	_, err = artifacts.DecodeBackupAttestation(append(bytes.Clone(valid), 0x00))
	require.ErrorIs(t, err, artifacts.ErrInvalid, "trailing bytes")

	_, err = artifacts.DecodeBackupAttestation(valid[:len(valid)-1])
	require.ErrorIs(t, err, artifacts.ErrInvalid, "truncated")

	layout2 := demoBackupAttestationFields(t, demoOwnerID())
	layout2.Version = 2

	_, err = artifacts.DecodeBackupAttestation(layout2.Canonical())
	require.ErrorIs(t, err, artifacts.ErrUnsupported, "layout 2")

	six := demoBackupAttestationFields(t, demoOwnerID())
	six.Version = artifacts.BackupAttestationVersion
	six.Backups = backupRefs(6)

	_, err = artifacts.DecodeBackupAttestation(six.Canonical())
	require.ErrorIs(t, err, artifacts.ErrInvalid, "more copies than a vault has seats")

	_, err = artifacts.DecodeBackupAttestation(backupAttestationWithElement(t, canonical.New().
		String(demoSeat(1)).Finish()))
	require.ErrorIs(t, err, artifacts.ErrInvalid, "a copy reference with one field")

	_, err = artifacts.DecodeBackupAttestation(backupAttestationWithElement(t, canonical.New().
		String(demoSeat(1)).String(demoVault().Hash()).String("").Finish()))
	require.ErrorIs(t, err, artifacts.ErrInvalid, "a copy reference with three fields")
}

// backupAttestationWithElement is the canonical encoding of the owner's
// demo attestation whose one copy reference is the raw element.
func backupAttestationWithElement(t *testing.T, element []byte) []byte {
	t.Helper()

	a := demoBackupAttestationFields(t, demoOwnerID())

	return canonical.New().
		Uint64(artifacts.BackupAttestationVersion).
		Bytes(a.VaultID[:]).
		Bytes(a.AccountID[:]).
		String(a.VaultHash).
		String(a.KeySetHash).
		Bytes(a.RoundID[:]).
		Bytes(a.SignerID[:]).
		Repeated(1, func(_ int, sub *canonical.Encoder) { sub.Nested(element) }).
		Int64(a.CreatedAtUnixMs).
		Finish()
}

// backupAttestationVectorFile mirrors testdata/vectors/backup_attestation.json.
type backupAttestationVectorFile struct {
	Warning           string                        `json:"warning"`
	Note              string                        `json:"note"`
	BackupAttestation backupAttestationVectorRecord `json:"backup_attestation"`
}

type backupAttestationVectorRecord struct {
	Domain            string                  `json:"domain"`
	SeedHex           string                  `json:"seed_hex"`
	IdentityPublicKey string                  `json:"identity_public_key_hex"`
	Version           uint64                  `json:"version"`
	VaultID           string                  `json:"vault_id"`
	AccountID         string                  `json:"account_id"`
	VaultHash         string                  `json:"vault_hash"`
	KeySetHash        string                  `json:"key_set_hash"`
	RoundID           string                  `json:"round_id"`
	SignerID          string                  `json:"signer_id"`
	Backups           []backupRefVectorRecord `json:"backups"`
	CreatedAtUnixMs   int64                   `json:"created_at_unix_ms"`
	CanonicalHex      string                  `json:"canonical_hex"`
	SignatureHex      string                  `json:"identity_signature_hex"`
}

type backupRefVectorRecord struct {
	Seat       string `json:"seat"`
	BackupHash string `json:"backup_hash"`
}

func TestBackupAttestationVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/backup_attestation.json")
	require.NoError(t, err)

	var file backupAttestationVectorFile

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(&file))

	rec := file.BackupAttestation
	require.Equal(t, "VKS_BACKUP_ATTESTATION_V1", rec.Domain)
	require.Equal(t, artifacts.BackupAttestationVersion, rec.Version)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, rec.SeedHex))
	require.Equal(t, rec.IdentityPublicKey, hex.EncodeToString(pub))

	backups := make([]artifacts.BackupRef, 0, len(rec.Backups))
	for _, ref := range rec.Backups {
		backups = append(backups, artifacts.BackupRef{Seat: ref.Seat, BackupHash: ref.BackupHash})
	}

	got, err := artifacts.NewBackupAttestation(priv, artifacts.BackupAttestation{
		Version:           0,
		VaultID:           uuid.MustParse(rec.VaultID),
		AccountID:         uuid.MustParse(rec.AccountID),
		VaultHash:         rec.VaultHash,
		KeySetHash:        rec.KeySetHash,
		RoundID:           uuid.MustParse(rec.RoundID),
		SignerID:          uuid.MustParse(rec.SignerID),
		Backups:           backups,
		CreatedAtUnixMs:   rec.CreatedAtUnixMs,
		IdentitySignature: nil,
	})
	require.NoError(t, err)

	require.Equal(t, rec.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, rec.SignatureHex, hex.EncodeToString(got.IdentitySignature))
	require.NoError(t, got.Verify(pub))
	require.Equal(t, demoBackupAttestation(t, demoOwnerID()), got,
		"the vector records the owner's attestation this package's fixtures build")
}
