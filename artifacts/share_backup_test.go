package artifacts_test

import (
	"bytes"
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

// demoRoundIDString is the id of the demo backup round.
const demoRoundIDString = "019d0000-0000-7000-8000-0000000000e1"

func demoRoundID() uuid.UUID { return uuid.MustParse(demoRoundIDString) }

// Lengths of the demo backup's opaque parts. They only have to be within
// the bounds: this package does not parse either.
const (
	demoBackupPublicShareBytes = 32
	demoBackupCiphertextBytes  = 64
)

// demoBackupPublicShare is the opaque share public part of signer's demo
// backup: 0xb5 followed by the last byte of the signer id, repeated.
func demoBackupPublicShare(signer uuid.UUID) []byte {
	return append([]byte{0xb5}, bytes.Repeat([]byte{signer[15]}, demoBackupPublicShareBytes-1)...)
}

// demoBackupCiphertext is the opaque ciphertext of signer's demo backup:
// 0xbc followed by the last byte of the signer id, repeated.
func demoBackupCiphertext(signer uuid.UUID) []byte {
	return append([]byte{0xbc}, bytes.Repeat([]byte{signer[15]}, demoBackupCiphertextBytes-1)...)
}

// demoShareBackupFields is signer's unsigned backup of its share of the demo
// account on seat, made in the demo round for demoVaultV2 and demoKeySet.
func demoShareBackupFields(t *testing.T, signer uuid.UUID, seat string) artifacts.ShareBackup {
	t.Helper()

	return artifacts.ShareBackup{
		Version:           0,
		VaultID:           demoVaultID(),
		AccountID:         demoAccountID(),
		Seat:              seat,
		SignerID:          signer,
		VaultHash:         demoVaultV2().Hash(),
		KeySetHash:        demoKeySetHash(t),
		RoundID:           demoRoundID(),
		OwnPublicShare:    ownShare(t, demoShareScalar(t, signer)),
		PublicShare:       demoBackupPublicShare(signer),
		Ciphertext:        demoBackupCiphertext(signer),
		CreatedAtUnixMs:   demoCreatedAtUnixMs,
		IdentitySignature: nil,
	}
}

// demoShareBackup is demoShareBackupFields signed with signer's demo
// identity key.
func demoShareBackup(t *testing.T, signer uuid.UUID, seat string) *artifacts.ShareBackup {
	t.Helper()

	b, err := artifacts.NewShareBackup(demoSignerPrivateKeys(t)[signer], demoShareBackupFields(t, signer, seat))
	require.NoError(t, err)

	return b
}

// resignShareBackup signs b's canonical bytes under the share backup domain
// with priv, without validating anything.
func resignShareBackup(t *testing.T, b *artifacts.ShareBackup, priv identity.PrivateKey) {
	t.Helper()

	sig, err := identity.Sign(priv, canonical.DomainShareBackup, b.Canonical())
	require.NoError(t, err)

	b.IdentitySignature = sig
}

func TestBackupLabelIsDeterministicAndCoversEveryInput(t *testing.T) {
	t.Parallel()

	vaultHash, keySetHash := demoVaultV2().Hash(), demoKeySetHash(t)

	base, err := artifacts.BackupLabel(demoVaultID(), demoAccountID(), demoSeat(1), vaultHash, keySetHash)
	require.NoError(t, err)
	require.Regexp(t, `^sha256:[0-9a-f]{64}$`, base)

	again, err := artifacts.BackupLabel(demoVaultID(), demoAccountID(), demoSeat(1), vaultHash, keySetHash)
	require.NoError(t, err)
	require.Equal(t, base, again)

	vaultID, accountID := demoVaultID(), demoAccountID()
	want := canonical.HashString(canonical.DomainShareBackupLabel, canonical.New().
		Bytes(vaultID[:]).
		Bytes(accountID[:]).
		String(demoSeat(1)).
		String(vaultHash).
		String(keySetHash).
		Finish())
	require.Equal(t, want, base, "the label is reproducible from its five inputs alone")

	for name, label := range map[string]func() (string, error){
		"vault_id": func() (string, error) {
			return artifacts.BackupLabel(testUUID(t, 0x71), demoAccountID(), demoSeat(1), vaultHash, keySetHash)
		},
		"account_id": func() (string, error) {
			return artifacts.BackupLabel(demoVaultID(), testUUID(t, 0x72), demoSeat(1), vaultHash, keySetHash)
		},
		"seat": func() (string, error) {
			return artifacts.BackupLabel(demoVaultID(), demoAccountID(), demoSeat(2), vaultHash, keySetHash)
		},
		"vault_hash": func() (string, error) {
			return artifacts.BackupLabel(demoVaultID(), demoAccountID(), demoSeat(1), demoVault().Hash(), keySetHash)
		},
		"key_set_hash": func() (string, error) {
			return artifacts.BackupLabel(demoVaultID(), demoAccountID(), demoSeat(1), vaultHash, vaultHash)
		},
	} {
		got, err := label()
		require.NoError(t, err, name)
		require.NotEqual(t, base, got, name)
	}
}

func TestBackupLabelRejects(t *testing.T) {
	t.Parallel()

	vaultHash, keySetHash := demoVaultV2().Hash(), demoKeySetHash(t)

	for name, label := range map[string]func() (string, error){
		"nil vault": func() (string, error) {
			return artifacts.BackupLabel(uuid.Nil, demoAccountID(), demoSeat(1), vaultHash, keySetHash)
		},
		"nil account": func() (string, error) {
			return artifacts.BackupLabel(demoVaultID(), uuid.Nil, demoSeat(1), vaultHash, keySetHash)
		},
		"seat party1": func() (string, error) {
			return artifacts.BackupLabel(demoVaultID(), demoAccountID(), "party1", vaultHash, keySetHash)
		},
		"uppercase vault hash": func() (string, error) {
			return artifacts.BackupLabel(demoVaultID(), demoAccountID(), demoSeat(1), upperHash(vaultHash), keySetHash)
		},
		"empty key-set hash": func() (string, error) {
			return artifacts.BackupLabel(demoVaultID(), demoAccountID(), demoSeat(1), vaultHash, "")
		},
	} {
		got, err := label()
		require.ErrorIs(t, err, artifacts.ErrInvalid, name)
		require.Empty(t, got, name)
	}
}

func TestShareBackupVerifies(t *testing.T) {
	t.Parallel()

	ownerPub, ownerPriv := keypairFromSeed(t, demoOwnerSeed)

	b := demoShareBackup(t, demoOwnerID(), demoSeat(1))
	require.Equal(t, artifacts.ShareBackupVersion, b.Version)
	require.NoError(t, b.Verify(ownerPub))

	label, err := b.Label()
	require.NoError(t, err)

	want, err := artifacts.BackupLabel(b.VaultID, b.AccountID, b.Seat, b.VaultHash, b.KeySetHash)
	require.NoError(t, err)
	require.Equal(t, want, label)

	for name, mutate := range map[string]func(*artifacts.ShareBackup){
		"one-byte public share":          func(b *artifacts.ShareBackup) { b.PublicShare = []byte{0x01} },
		"largest public share":           func(b *artifacts.ShareBackup) { b.PublicShare = make([]byte, 4096) },
		"one-byte ciphertext":            func(b *artifacts.ShareBackup) { b.Ciphertext = []byte{0x01} },
		"largest ciphertext":             func(b *artifacts.ShareBackup) { b.Ciphertext = make([]byte, 262144) },
		"layout-1 derived seat":          func(b *artifacts.ShareBackup) { b.Seat = artifacts.PartyName(demoOwnerID()) },
		"caller's version and signature": func(b *artifacts.ShareBackup) { b.Version, b.IdentitySignature = 9, []byte{1} },
	} {
		fields := demoShareBackupFields(t, demoOwnerID(), demoSeat(1))
		mutate(&fields)

		got, err := artifacts.NewShareBackup(ownerPriv, fields)
		require.NoError(t, err, name)
		require.NoError(t, got.Verify(ownerPub), name)
	}

	require.Equal(t, artifacts.MaxBackupPublicShareBytes, 4096)
	require.Equal(t, artifacts.MaxBackupCiphertextBytes, 262144)
}

func TestShareBackupRejects(t *testing.T) {
	t.Parallel()

	ownerPub, ownerPriv := keypairFromSeed(t, demoOwnerSeed)
	// x = 0 gives y² = 7, which has no root modulo the field prime.
	offCurve := append([]byte{0x02}, make([]byte, 32)...)

	// NewShareBackup refuses each value with ErrInvalid; the same value,
	// signed anyway, fails Verify with ErrInvalid.
	for name, mutate := range map[string]func(*artifacts.ShareBackup){
		"nil vault":               func(b *artifacts.ShareBackup) { b.VaultID = uuid.Nil },
		"nil account":             func(b *artifacts.ShareBackup) { b.AccountID = uuid.Nil },
		"nil signer":              func(b *artifacts.ShareBackup) { b.SignerID = uuid.Nil },
		"nil round":               func(b *artifacts.ShareBackup) { b.RoundID = uuid.Nil },
		"bad seat":                func(b *artifacts.ShareBackup) { b.Seat = "party1" },
		"empty seat":              func(b *artifacts.ShareBackup) { b.Seat = "" },
		"malformed vault hash":    func(b *artifacts.ShareBackup) { b.VaultHash = "sha256:00" },
		"malformed key-set hash":  func(b *artifacts.ShareBackup) { b.KeySetHash = "" },
		"65-byte own share":       func(b *artifacts.ShareBackup) { b.OwnPublicShare = freshAccountPub(t) },
		"off-curve own share":     func(b *artifacts.ShareBackup) { b.OwnPublicShare = offCurve },
		"empty public share":      func(b *artifacts.ShareBackup) { b.PublicShare = nil },
		"4097-byte public share":  func(b *artifacts.ShareBackup) { b.PublicShare = make([]byte, 4097) },
		"empty ciphertext":        func(b *artifacts.ShareBackup) { b.Ciphertext = nil },
		"262145-byte ciphertext":  func(b *artifacts.ShareBackup) { b.Ciphertext = make([]byte, 262145) },
		"uppercase key-set hash":  func(b *artifacts.ShareBackup) { b.KeySetHash = upperHash(b.KeySetHash) },
		"seat with uppercase id":  func(b *artifacts.ShareBackup) { b.Seat = upperSeat(b.Seat) },
		"empty own public share":  func(b *artifacts.ShareBackup) { b.OwnPublicShare = nil },
		"vault hash without kind": func(b *artifacts.ShareBackup) { b.VaultHash = b.VaultHash[len("sha256:"):] },
	} {
		fields := demoShareBackupFields(t, demoOwnerID(), demoSeat(1))
		mutate(&fields)

		got, err := artifacts.NewShareBackup(ownerPriv, fields)
		require.ErrorIs(t, err, artifacts.ErrInvalid, name)
		require.Nil(t, got, name)

		fields.Version = artifacts.ShareBackupVersion
		resignShareBackup(t, &fields, ownerPriv)
		require.ErrorIs(t, fields.Verify(ownerPub), artifacts.ErrInvalid, name)
		require.NotErrorIs(t, fields.Verify(ownerPub), artifacts.ErrSignatureInvalid, name)
	}

	layout := *demoShareBackup(t, demoOwnerID(), demoSeat(1))
	layout.Version = 2
	resignShareBackup(t, &layout, ownerPriv)
	require.ErrorIs(t, layout.Verify(ownerPub), artifacts.ErrUnsupported, "another layout")

	var none *artifacts.ShareBackup
	require.ErrorIs(t, none.Verify(ownerPub), artifacts.ErrInvalid, "nil backup")

	_, err := none.Label()
	require.ErrorIs(t, err, artifacts.ErrInvalid, "nil backup label")

	corrupted := *demoShareBackup(t, demoOwnerID(), demoSeat(1))
	corrupted.IdentitySignature = bytes.Clone(corrupted.IdentitySignature)
	corrupted.IdentitySignature[0] ^= 0xff
	require.ErrorIs(t, corrupted.Verify(ownerPub), artifacts.ErrSignatureInvalid, "corrupted signature")

	limitsPub, _ := keypairFromSeed(t, demoLimitsSeed)
	require.ErrorIs(t, demoShareBackup(t, demoOwnerID(), demoSeat(1)).Verify(limitsPub),
		artifacts.ErrSignatureInvalid, "another key")
}

// upperHash returns hash with its hex digits in upper case.
func upperHash(hash string) string {
	return hash[:len("sha256:")] + string(bytes.ToUpper([]byte(hash[len("sha256:"):])))
}

// upperSeat returns seat with the hex digits of its id in upper case.
func upperSeat(seat string) string {
	return artifacts.SeatPrefix + string(bytes.ToUpper([]byte(seat[len(artifacts.SeatPrefix):])))
}

func TestShareBackupHashExcludesTheSignatureAndCoversFields(t *testing.T) {
	t.Parallel()

	signed := demoShareBackup(t, demoOwnerID(), demoSeat(1))
	base := signed.Hash()
	require.Equal(t, canonical.HashString(canonical.DomainShareBackupHash, signed.Canonical()), base)
	require.NotEqual(t, canonical.HashString(canonical.DomainShareBackup, signed.Canonical()), base,
		"the backup hash is not the digest its signature stands over")

	unsigned := *signed
	unsigned.IdentitySignature = nil
	require.Equal(t, base, unsigned.Hash(), "the signature is not hashed")

	ownerPub, _ := keypairFromSeed(t, demoOwnerSeed)

	flips := map[string]func(*artifacts.ShareBackup){
		"vault_id":           func(b *artifacts.ShareBackup) { b.VaultID = testUUID(t, 0x71) },
		"account_id":         func(b *artifacts.ShareBackup) { b.AccountID = testUUID(t, 0x72) },
		"seat":               func(b *artifacts.ShareBackup) { b.Seat = demoSeat(2) },
		"signer_id":          func(b *artifacts.ShareBackup) { b.SignerID = demoLimitsID() },
		"vault_hash":         func(b *artifacts.ShareBackup) { b.VaultHash = demoVault().Hash() },
		"key_set_hash":       func(b *artifacts.ShareBackup) { b.KeySetHash = demoVault().Hash() },
		"round_id":           func(b *artifacts.ShareBackup) { b.RoundID = testUUID(t, 0x73) },
		"own_public_share":   func(b *artifacts.ShareBackup) { b.OwnPublicShare = ownShare(t, 9) },
		"public_share":       func(b *artifacts.ShareBackup) { b.PublicShare = []byte{0x01} },
		"ciphertext":         func(b *artifacts.ShareBackup) { b.Ciphertext = []byte{0x01} },
		"created_at_unix_ms": func(b *artifacts.ShareBackup) { b.CreatedAtUnixMs++ },
	}

	for name, flip := range flips {
		b := *signed
		flip(&b)
		require.NotEqual(t, base, b.Hash(), name)
		require.ErrorIs(t, b.Verify(ownerPub), artifacts.ErrSignatureInvalid, "the signature covers "+name)
	}

	layout := *signed
	layout.Version = 2
	require.NotEqual(t, base, layout.Hash(), "version")
	require.Len(t, flips, 11, "twelve encoded fields: the eleven above and the layout")
}

func TestShareBackupDecodeRoundTrips(t *testing.T) {
	t.Parallel()

	ownerPub, ownerPriv := keypairFromSeed(t, demoOwnerSeed)

	largest := demoShareBackupFields(t, demoOwnerID(), demoSeat(1))
	largest.Ciphertext = bytes.Repeat([]byte{0xc7}, artifacts.MaxBackupCiphertextBytes)
	largest.PublicShare = bytes.Repeat([]byte{0x5e}, artifacts.MaxBackupPublicShareBytes)

	big, err := artifacts.NewShareBackup(ownerPriv, largest)
	require.NoError(t, err)

	for _, b := range []*artifacts.ShareBackup{demoShareBackup(t, demoOwnerID(), demoSeat(1)), big} {
		raw := b.Canonical()

		got, err := artifacts.DecodeShareBackup(raw)
		require.NoError(t, err)
		require.Nil(t, got.IdentitySignature, "the signature is not part of the canonical bytes")
		require.Equal(t, raw, got.Canonical())

		got.IdentitySignature = b.IdentitySignature
		require.Equal(t, b, got)
		require.NoError(t, got.Verify(ownerPub))

		// The decoded value owns its bytes.
		for i := range raw {
			raw[i] = 0
		}

		require.Equal(t, b.Canonical(), got.Canonical())
	}

	valid := demoShareBackup(t, demoOwnerID(), demoSeat(1)).Canonical()

	_, err = artifacts.DecodeShareBackup(append(bytes.Clone(valid), 0x00))
	require.ErrorIs(t, err, artifacts.ErrInvalid, "trailing bytes")

	_, err = artifacts.DecodeShareBackup(valid[:len(valid)-1])
	require.ErrorIs(t, err, artifacts.ErrInvalid, "truncated")

	layout2 := demoShareBackupFields(t, demoOwnerID(), demoSeat(1))
	layout2.Version = 2

	_, err = artifacts.DecodeShareBackup(layout2.Canonical())
	require.ErrorIs(t, err, artifacts.ErrUnsupported, "layout 2")

	for name, mutate := range map[string]func(*artifacts.ShareBackup){
		"oversized own share":    func(b *artifacts.ShareBackup) { b.OwnPublicShare = freshAccountPub(t) },
		"oversized public share": func(b *artifacts.ShareBackup) { b.PublicShare = make([]byte, 4097) },
		"oversized ciphertext":   func(b *artifacts.ShareBackup) { b.Ciphertext = make([]byte, 262145) },
	} {
		fields := demoShareBackupFields(t, demoOwnerID(), demoSeat(1))
		fields.Version = artifacts.ShareBackupVersion
		mutate(&fields)

		_, err = artifacts.DecodeShareBackup(fields.Canonical())
		require.ErrorIs(t, err, artifacts.ErrInvalid, name)
	}
}

// shareBackupVectorFile mirrors testdata/vectors/share_backup.json.
type shareBackupVectorFile struct {
	Warning     string                  `json:"warning"`
	Note        string                  `json:"note"`
	ShareBackup shareBackupVectorRecord `json:"share_backup"`
}

type shareBackupVectorRecord struct {
	Domain            string `json:"domain"`
	HashDomain        string `json:"hash_domain"`
	LabelDomain       string `json:"label_domain"`
	SeedHex           string `json:"seed_hex"`
	IdentityPublicKey string `json:"identity_public_key_hex"`
	Version           uint64 `json:"version"`
	VaultID           string `json:"vault_id"`
	AccountID         string `json:"account_id"`
	Seat              string `json:"seat"`
	SignerID          string `json:"signer_id"`
	VaultHash         string `json:"vault_hash"`
	KeySetHash        string `json:"key_set_hash"`
	RoundID           string `json:"round_id"`
	OwnPublicShareHex string `json:"own_public_share_hex"`
	PublicShareHex    string `json:"public_share_hex"`
	CiphertextHex     string `json:"ciphertext_hex"`
	CreatedAtUnixMs   int64  `json:"created_at_unix_ms"`
	CanonicalHex      string `json:"canonical_hex"`
	SignatureHex      string `json:"identity_signature_hex"`
	Hash              string `json:"hash"`
	Label             string `json:"label"`
	LabelInputHex     string `json:"label_input_hex"`
}

func TestShareBackupVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/share_backup.json")
	require.NoError(t, err)

	var file shareBackupVectorFile

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(&file))

	rec := file.ShareBackup
	require.Equal(t, "VKS_SHARE_BACKUP_V1", rec.Domain)
	require.Equal(t, "VKS_SHARE_BACKUP_HASH_V1", rec.HashDomain)
	require.Equal(t, "VKS_SHARE_BACKUP_LABEL_V1", rec.LabelDomain)
	require.Equal(t, artifacts.ShareBackupVersion, rec.Version)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, rec.SeedHex))
	require.Equal(t, rec.IdentityPublicKey, hex.EncodeToString(pub))

	got, err := artifacts.NewShareBackup(priv, artifacts.ShareBackup{
		Version:           0,
		VaultID:           uuid.MustParse(rec.VaultID),
		AccountID:         uuid.MustParse(rec.AccountID),
		Seat:              rec.Seat,
		SignerID:          uuid.MustParse(rec.SignerID),
		VaultHash:         rec.VaultHash,
		KeySetHash:        rec.KeySetHash,
		RoundID:           uuid.MustParse(rec.RoundID),
		OwnPublicShare:    mustDecodeHex(t, rec.OwnPublicShareHex),
		PublicShare:       mustDecodeHex(t, rec.PublicShareHex),
		Ciphertext:        mustDecodeHex(t, rec.CiphertextHex),
		CreatedAtUnixMs:   rec.CreatedAtUnixMs,
		IdentitySignature: nil,
	})
	require.NoError(t, err)

	require.Equal(t, rec.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, rec.SignatureHex, hex.EncodeToString(got.IdentitySignature))
	require.Equal(t, rec.Hash, got.Hash())

	label, err := got.Label()
	require.NoError(t, err)
	require.Equal(t, rec.Label, label)

	// The label's input, spelled out from the record's own five fields, so
	// another implementation can check its encoding before its hash.
	vaultID, accountID := uuid.MustParse(rec.VaultID), uuid.MustParse(rec.AccountID)
	labelInput := canonical.New().
		Bytes(vaultID[:]).
		Bytes(accountID[:]).
		String(rec.Seat).
		String(rec.VaultHash).
		String(rec.KeySetHash).
		Finish()
	require.Equal(t, rec.LabelInputHex, hex.EncodeToString(labelInput))
	require.Equal(t, label, canonical.HashString(canonical.DomainShareBackupLabel, labelInput))
	require.NoError(t, got.Verify(pub))
	require.Equal(t, demoShareBackup(t, demoOwnerID(), demoSeat(1)), got,
		"the vector records the owner's backup this package's fixtures build")
}
