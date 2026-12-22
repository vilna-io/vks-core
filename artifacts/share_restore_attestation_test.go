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

// demoRestoredShareScalar is the scalar behind the newcomer's restored own
// public share.
const demoRestoredShareScalar = 3

// demoRestoreAttestationFields is the newcomer's unsigned statement that
// the demo restore succeeded.
func demoRestoreAttestationFields(t *testing.T) artifacts.ShareRestoreAttestation {
	t.Helper()

	return artifacts.ShareRestoreAttestation{
		Version:             0,
		VaultID:             demoVaultID(),
		AccountID:           demoAccountID(),
		AccountManifestHash: demoRestoreManifestHash(t),
		KeyEpoch:            demoRestoreKeyEpoch,
		Seat:                demoSeat(2),
		AttemptID:           demoRestoreAttemptID(),
		BackupHash:          demoRestoreBackupHash(t),
		SignerID:            newcomerID(t),
		Refusal:             "",
		OwnPublicShare:      ownShare(t, demoRestoredShareScalar),
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
		IdentitySignature:   nil,
	}
}

// demoRestoreAttestation is demoRestoreAttestationFields signed by the
// newcomer, with refusal set and the share cleared when refusal is not
// empty.
func demoRestoreAttestation(
	t *testing.T, refusal artifacts.RestoreAttestationRefusal,
) *artifacts.ShareRestoreAttestation {
	t.Helper()

	fields := demoRestoreAttestationFields(t)
	if refusal != "" {
		fields.Refusal = refusal
		fields.OwnPublicShare = nil
	}

	a, err := artifacts.NewShareRestoreAttestation(newcomerIdentityKey(t), fields)
	require.NoError(t, err)

	return a
}

// resignRestoreAttestation signs a's canonical bytes under the restore
// attestation domain with priv, without validating anything.
func resignRestoreAttestation(t *testing.T, a *artifacts.ShareRestoreAttestation, priv identity.PrivateKey) {
	t.Helper()

	sig, err := identity.Sign(priv, canonical.DomainShareRestoreAttestation, a.Canonical())
	require.NoError(t, err)

	a.IdentitySignature = sig
}

func TestShareRestoreAttestationVerifies(t *testing.T) {
	t.Parallel()

	pub := publicOf(t, newcomerIdentityKey(t))

	restored := demoRestoreAttestation(t, "")
	require.Equal(t, artifacts.ShareRestoreAttestationVersion, restored.Version)
	require.NoError(t, restored.Verify(pub))

	codes := map[artifacts.RestoreAttestationRefusal]string{
		artifacts.RestoreAttestationPartsInconsistent:  "parts_inconsistent",
		artifacts.RestoreAttestationBackupInvalid:      "backup_invalid",
		artifacts.RestoreAttestationCertificateInvalid: "certificate_invalid",
	}

	for code, want := range codes {
		require.Equal(t, want, string(code))

		refused := demoRestoreAttestation(t, code)
		require.Empty(t, refused.OwnPublicShare)
		require.NoError(t, refused.Verify(pub), want)
	}
}

func TestShareRestoreAttestationRejects(t *testing.T) {
	t.Parallel()

	priv := newcomerIdentityKey(t)
	pub := publicOf(t, priv)
	// x = 0 gives y² = 7, which has no root modulo the field prime.
	offCurve := append([]byte{0x02}, make([]byte, 32)...)

	for name, mutate := range map[string]func(*artifacts.ShareRestoreAttestation){
		"refusal with a share": func(a *artifacts.ShareRestoreAttestation) {
			a.Refusal = artifacts.RestoreAttestationBackupInvalid
		},
		"restored without a share": func(a *artifacts.ShareRestoreAttestation) { a.OwnPublicShare = nil },
		"off-curve share":          func(a *artifacts.ShareRestoreAttestation) { a.OwnPublicShare = offCurve },
		"uncompressed share": func(a *artifacts.ShareRestoreAttestation) {
			a.OwnPublicShare = bytes.Repeat([]byte{0x04}, 65)
		},
		"unknown refusal": func(a *artifacts.ShareRestoreAttestation) {
			a.Refusal, a.OwnPublicShare = "unknown", nil
		},
		"nil signer":              func(a *artifacts.ShareRestoreAttestation) { a.SignerID = uuid.Nil },
		"nil vault":               func(a *artifacts.ShareRestoreAttestation) { a.VaultID = uuid.Nil },
		"nil account":             func(a *artifacts.ShareRestoreAttestation) { a.AccountID = uuid.Nil },
		"nil attempt":             func(a *artifacts.ShareRestoreAttestation) { a.AttemptID = uuid.Nil },
		"malformed manifest hash": func(a *artifacts.ShareRestoreAttestation) { a.AccountManifestHash = "sha256:" },
		"malformed backup hash": func(a *artifacts.ShareRestoreAttestation) {
			a.BackupHash = upperHash(a.BackupHash)
		},
		"bad seat": func(a *artifacts.ShareRestoreAttestation) { a.Seat = upperSeat(a.Seat) },
		// A restore continues a certificate, so it is never at the epoch of
		// an account's first one.
		"key epoch 0": func(a *artifacts.ShareRestoreAttestation) { a.KeyEpoch = 0 },
	} {
		fields := demoRestoreAttestationFields(t)
		mutate(&fields)

		got, err := artifacts.NewShareRestoreAttestation(priv, fields)
		require.ErrorIs(t, err, artifacts.ErrInvalid, name)
		require.Nil(t, got, name)

		signed := demoRestoreAttestation(t, "")
		mutate(signed)
		resignRestoreAttestation(t, signed, priv)
		require.ErrorIs(t, signed.Verify(pub), artifacts.ErrInvalid, name)
	}

	a := demoRestoreAttestation(t, "")
	a.Version = 2
	require.ErrorIs(t, a.Verify(pub), artifacts.ErrUnsupported)

	var none *artifacts.ShareRestoreAttestation
	require.ErrorIs(t, none.Verify(pub), artifacts.ErrInvalid)

	ownerPub, _ := keypairFromSeed(t, demoOwnerSeed)
	require.ErrorIs(t, demoRestoreAttestation(t, "").Verify(ownerPub), artifacts.ErrSignatureInvalid)
}

func TestShareRestoreAttestationSignatureCoversEveryField(t *testing.T) {
	t.Parallel()

	pub := publicOf(t, newcomerIdentityKey(t))

	for name, mutate := range map[string]func(*artifacts.ShareRestoreAttestation){
		"vault":         func(a *artifacts.ShareRestoreAttestation) { a.VaultID = testUUID(t, 0x71) },
		"account":       func(a *artifacts.ShareRestoreAttestation) { a.AccountID = testUUID(t, 0x72) },
		"manifest hash": func(a *artifacts.ShareRestoreAttestation) { a.AccountManifestHash = demoVault().Hash() },
		"key epoch":     func(a *artifacts.ShareRestoreAttestation) { a.KeyEpoch++ },
		"seat":          func(a *artifacts.ShareRestoreAttestation) { a.Seat = demoSeat(3) },
		"attempt":       func(a *artifacts.ShareRestoreAttestation) { a.AttemptID = testUUID(t, 0x74) },
		"backup hash":   func(a *artifacts.ShareRestoreAttestation) { a.BackupHash = demoVault().Hash() },
		"signer":        func(a *artifacts.ShareRestoreAttestation) { a.SignerID = demoOwnerID() },
		"share":         func(a *artifacts.ShareRestoreAttestation) { a.OwnPublicShare = ownShare(t, 5) },
		"created at":    func(a *artifacts.ShareRestoreAttestation) { a.CreatedAtUnixMs++ },
	} {
		a := demoRestoreAttestation(t, "")
		mutate(a)
		require.ErrorIs(t, a.Verify(pub), artifacts.ErrSignatureInvalid, name)
	}

	refused := demoRestoreAttestation(t, artifacts.RestoreAttestationBackupInvalid)
	refused.Refusal = artifacts.RestoreAttestationCertificateInvalid
	require.ErrorIs(t, refused.Verify(pub), artifacts.ErrSignatureInvalid, "refusal")
}

func TestShareRestoreAttestationDecodeRoundTrips(t *testing.T) {
	t.Parallel()

	pub := publicOf(t, newcomerIdentityKey(t))

	for name, want := range map[string]*artifacts.ShareRestoreAttestation{
		"restored": demoRestoreAttestation(t, ""),
		"refused":  demoRestoreAttestation(t, artifacts.RestoreAttestationPartsInconsistent),
	} {
		encoded := want.Canonical()

		got, err := artifacts.DecodeShareRestoreAttestation(encoded)
		require.NoError(t, err, name)
		require.Nil(t, got.IdentitySignature, name)

		got.IdentitySignature = want.IdentitySignature
		require.Equal(t, want, got, name)

		for i := range encoded {
			encoded[i] = 0
		}

		require.NoError(t, got.Verify(pub), name)
	}

	a := demoRestoreAttestation(t, "")
	valid := a.Canonical()

	other := *a
	other.Version = 2
	_, err := artifacts.DecodeShareRestoreAttestation(other.Canonical())
	require.ErrorIs(t, err, artifacts.ErrUnsupported)

	long := *a
	long.OwnPublicShare = make([]byte, 34)

	for name, raw := range map[string][]byte{
		"empty":         {},
		"trailing byte": append(bytes.Clone(valid), 0x00),
		"truncated":     valid[:len(valid)-2],
		"long share":    long.Canonical(),
	} {
		got, err := artifacts.DecodeShareRestoreAttestation(raw)
		require.ErrorIs(t, err, artifacts.ErrInvalid, name)
		require.Nil(t, got, name)
	}
}

type restoreAttestationVectorRecord struct {
	Domain              string `json:"domain"`
	SeedHex             string `json:"seed_hex"`
	IdentityPublicKey   string `json:"identity_public_key_hex"`
	Version             uint64 `json:"version"`
	VaultID             string `json:"vault_id"`
	AccountID           string `json:"account_id"`
	AccountManifestHash string `json:"account_manifest_hash"`
	KeyEpoch            uint64 `json:"key_epoch"`
	Seat                string `json:"seat"`
	AttemptID           string `json:"attempt_id"`
	BackupHash          string `json:"backup_hash"`
	SignerID            string `json:"signer_id"`
	Refusal             string `json:"refusal"`
	OwnPublicShareHex   string `json:"own_public_share_hex"`
	CreatedAtUnixMs     int64  `json:"created_at_unix_ms"`
	CanonicalHex        string `json:"canonical_hex"`
	SignatureHex        string `json:"identity_signature_hex"`
}

type restoreAttestationVectorFile struct {
	Note     string                         `json:"note"`
	Warning  string                         `json:"warning"`
	Restored restoreAttestationVectorRecord `json:"restored"`
	Refused  restoreAttestationVectorRecord `json:"refused"`
}

func TestShareRestoreAttestationVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/share_restore_attestation.json")
	require.NoError(t, err)

	var file restoreAttestationVectorFile

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(&file))

	for name, vectorCase := range map[string]struct {
		rec     restoreAttestationVectorRecord
		fixture *artifacts.ShareRestoreAttestation
	}{
		"restored": {file.Restored, demoRestoreAttestation(t, "")},
		"refused":  {file.Refused, demoRestoreAttestation(t, artifacts.RestoreAttestationBackupInvalid)},
	} {
		rec := vectorCase.rec
		require.Equal(t, "VKS_SHARE_RESTORE_ATTESTATION_V1", rec.Domain, name)

		pub, priv := keypairFromSeed(t, mustSeedByte(t, rec.SeedHex))
		require.Equal(t, rec.IdentityPublicKey, hex.EncodeToString(pub), name)

		got, err := artifacts.NewShareRestoreAttestation(priv, artifacts.ShareRestoreAttestation{
			Version:             rec.Version,
			VaultID:             uuid.MustParse(rec.VaultID),
			AccountID:           uuid.MustParse(rec.AccountID),
			AccountManifestHash: rec.AccountManifestHash,
			KeyEpoch:            rec.KeyEpoch,
			Seat:                rec.Seat,
			AttemptID:           uuid.MustParse(rec.AttemptID),
			BackupHash:          rec.BackupHash,
			SignerID:            uuid.MustParse(rec.SignerID),
			Refusal:             artifacts.RestoreAttestationRefusal(rec.Refusal),
			OwnPublicShare:      cloneOrNil(mustDecodeHex(t, rec.OwnPublicShareHex)),
			CreatedAtUnixMs:     rec.CreatedAtUnixMs,
			IdentitySignature:   nil,
		})
		require.NoError(t, err, name)
		require.Equal(t, rec.CanonicalHex, hex.EncodeToString(got.Canonical()), name)
		require.Equal(t, rec.SignatureHex, hex.EncodeToString(got.IdentitySignature), name)
		require.NoError(t, got.Verify(pub), name)
		require.Equal(t, vectorCase.fixture, got, name)
	}
}

// cloneOrNil returns nil for an empty slice, as the fixtures hold it.
func cloneOrNil(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}

	return b
}
