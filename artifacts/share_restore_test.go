package artifacts_test

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
)

// The demo restore: the holder of seat 2 of the demo vault is replaced by
// the newcomer, and the owner (seat 1) and the manager (seat 3) each send
// it their part of the limits signer's old backup of seat 2.
const (
	demoNewcomerSeed           byte   = 0x50
	demoRestoreAttemptIDString        = "019d0000-0000-7000-8000-0000000000d5"
	demoRestoreMessageIDString        = "019d0000-0000-7000-8000-0000000000d6"
	demoRestoreKeyEpoch        uint64 = 1
	demoRestoreExpiresAfterMs  int64  = 60_000
)

func demoRestoreAttemptID() uuid.UUID { return uuid.MustParse(demoRestoreAttemptIDString) }
func demoRestoreMessageID() uuid.UUID { return uuid.MustParse(demoRestoreMessageIDString) }

// demoPartial is the opaque decryption part an issuer seals: 32 bytes, 0x9a
// followed by the last byte of the issuer id.
func demoPartial(issuer uuid.UUID) []byte {
	return append([]byte{0x9a}, bytes.Repeat([]byte{issuer[15]}, 31)...)
}

// newcomerEncryptionKey is the newcomer's encryption key pair, the one
// newHolder fingerprints.
func newcomerEncryptionKey(t *testing.T, seed byte) (envelope.EncryptionPublicKey, envelope.EncryptionPrivateKey) {
	t.Helper()

	pub, priv, err := envelope.GenerateEncryptionKey(bytes.NewReader(bytes.Repeat([]byte{seed}, 32)))
	require.NoError(t, err)

	return pub, priv
}

// restoreVersionWith is demoVaultV2 with seat 2 handed to newHolder(seed).
func restoreVersionWith(t *testing.T, seed byte) artifacts.VaultManifest {
	t.Helper()

	newcomer, _ := newHolder(t, seed)
	version := replaceWith(t, demoVaultV2(), demoSeat(2), newcomer)
	require.NoError(t, version.Validate())

	return version
}

// demoRestoreVersion is the newcomer's version of the demo vault.
func demoRestoreVersion(t *testing.T) artifacts.VaultManifest {
	t.Helper()

	return restoreVersionWith(t, demoNewcomerSeed)
}

// demoRestoreManifestHash is the hash of the demo account's new manifest:
// key epoch 1 under the newcomer's version.
func demoRestoreManifestHash(t *testing.T) string {
	t.Helper()

	account := demoAccountManifestFor(demoRestoreVersion(t).Hash())
	account.KeyEpoch = demoRestoreKeyEpoch

	return account.Hash()
}

// demoRestoreBackupHash is the copy being restored: the limits signer's
// backup of seat 2.
func demoRestoreBackupHash(t *testing.T) string {
	t.Helper()

	return demoShareBackup(t, demoLimitsID(), demoSeat(2)).Hash()
}

// demoRestorePartFields is issuer's unsigned part for the demo restore.
// RecipientSignerID is deliberately wrong: NewShareRestorePart sets it.
func demoRestorePartFields(t *testing.T, issuer uuid.UUID) artifacts.ShareRestorePart {
	t.Helper()

	return artifacts.ShareRestorePart{
		Version:             0,
		VaultID:             demoVaultID(),
		AccountID:           demoAccountID(),
		AccountManifestHash: demoRestoreManifestHash(t),
		KeyEpoch:            demoRestoreKeyEpoch,
		Seat:                demoSeat(2),
		AttemptID:           demoRestoreAttemptID(),
		BackupHash:          demoRestoreBackupHash(t),
		IssuerSignerID:      issuer,
		RecipientSignerID:   testUUID(t, 0x7f),
		Refusal:             "",
		Part:                nil,
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
		IdentitySignature:   nil,
	}
}

// demoRestoreSeal seals issuer's demo partial to the newcomer of version.
func demoRestoreSeal(t *testing.T, version artifacts.VaultManifest, issuer uuid.UUID) artifacts.RestorePartSeal {
	t.Helper()

	recipient, _ := newcomerEncryptionKey(t, demoNewcomerSeed)

	return artifacts.RestorePartSeal{
		Version:         version,
		Recipient:       recipient,
		Suite:           protocol.SuiteCBMPCEcdsaMPACv1,
		MessageID:       demoRestoreMessageID(),
		ExpiresAtUnixMs: demoCreatedAtUnixMs + demoRestoreExpiresAfterMs,
		Partial:         demoPartial(issuer),
	}
}

// demoRestorePart is issuer's sealed and signed part for the demo restore.
func demoRestorePart(t *testing.T, issuer uuid.UUID) *artifacts.ShareRestorePart {
	t.Helper()

	p, err := artifacts.NewShareRestorePart(rand.Reader, demoSignerPrivateKeys(t)[issuer],
		demoRestorePartFields(t, issuer), demoRestoreSeal(t, demoRestoreVersion(t), issuer))
	require.NoError(t, err)

	return p
}

// demoRestoreRefusal is issuer's signed refusal of the demo restore.
func demoRestoreRefusal(
	t *testing.T, issuer uuid.UUID, refusal artifacts.RestoreRefusal,
) *artifacts.ShareRestorePart {
	t.Helper()

	fields := demoRestorePartFields(t, issuer)
	fields.RecipientSignerID = uuid.Nil
	fields.Refusal = refusal

	p, err := artifacts.NewShareRestoreRefusal(demoSignerPrivateKeys(t)[issuer], fields)
	require.NoError(t, err)

	return p
}

// resignRestorePart signs p's canonical bytes under the restore part domain
// with priv, without validating anything.
func resignRestorePart(t *testing.T, p *artifacts.ShareRestorePart, priv identity.PrivateKey) {
	t.Helper()

	sig, err := identity.Sign(priv, canonical.DomainShareRestorePart, p.Canonical())
	require.NoError(t, err)

	p.IdentitySignature = sig
}

// newcomerID is the signer id of the demo newcomer.
func newcomerID(t *testing.T) uuid.UUID {
	t.Helper()

	return testUUID(t, demoNewcomerSeed)
}

func TestShareRestorePartSealsToTheRecipientAndOpens(t *testing.T) {
	t.Parallel()

	ownerPub, _ := keypairFromSeed(t, demoOwnerSeed)
	_, recipientPriv := newcomerEncryptionKey(t, demoNewcomerSeed)

	p := demoRestorePart(t, demoOwnerID())
	require.Equal(t, artifacts.ShareRestorePartVersion, p.Version)
	require.Equal(t, newcomerID(t), p.RecipientSignerID, "the recipient is the version's holder, not the caller's id")
	require.NoError(t, p.Verify(ownerPub))

	h := p.Part.Header
	require.Equal(t, demoRestoreMessageID(), h.MessageID)
	require.Equal(t, p.AccountID, h.AccountID)
	require.Equal(t, p.AccountManifestHash, h.AccountManifestHash)
	require.Equal(t, p.KeyEpoch, h.KeyEpoch)
	require.Equal(t, p.AttemptID, h.AttemptID)
	require.Equal(t, protocol.SuiteCBMPCEcdsaMPACv1, h.Suite)
	require.Equal(t, demoOwnerID(), h.SenderSignerID)
	require.Equal(t, newcomerID(t), h.RecipientSignerID)
	require.Zero(t, h.Round)
	require.Zero(t, h.Sequence)
	require.Equal(t, p.CreatedAtUnixMs, h.CreatedAtUnixMs)
	require.Equal(t, demoCreatedAtUnixMs+demoRestoreExpiresAfterMs, h.ExpiresAtUnixMs)

	got, err := p.Open(ownerPub, recipientPriv)
	require.NoError(t, err)
	require.Equal(t, demoPartial(demoOwnerID()), got)

	for name, size := range map[string]int{"one byte": 1, "largest": artifacts.MaxRestorePartBytes} {
		seal := demoRestoreSeal(t, demoRestoreVersion(t), demoOwnerID())
		seal.Partial = bytes.Repeat([]byte{0x01}, size)

		bounded, err := artifacts.NewShareRestorePart(rand.Reader, demoSignerPrivateKeys(t)[demoOwnerID()],
			demoRestorePartFields(t, demoOwnerID()), seal)
		require.NoError(t, err, name)
		require.NoError(t, bounded.Verify(ownerPub), name)

		opened, err := bounded.Open(ownerPub, recipientPriv)
		require.NoError(t, err, name)
		require.Equal(t, seal.Partial, opened, name)
	}

	require.Equal(t, 1024, artifacts.MaxRestorePartBytes)
}

func TestNewShareRestorePartRefuses(t *testing.T) {
	t.Parallel()

	ownerPriv := demoSignerPrivateKeys(t)[demoOwnerID()]
	otherRecipient, _ := newcomerEncryptionKey(t, 0x51)

	for name, edit := range map[string]func(*artifacts.ShareRestorePart, *artifacts.RestorePartSeal){
		"recipient key not the holder's": func(_ *artifacts.ShareRestorePart, s *artifacts.RestorePartSeal) {
			s.Recipient = otherRecipient
		},
		"recipient key of another seat's holder": func(_ *artifacts.ShareRestorePart, s *artifacts.RestorePartSeal) {
			s.Version.Participants[1].EncryptionKeyFingerprint = otherRecipient.Fingerprint()
			s.Recipient = otherRecipient
		},
		"seat not in the version": func(p *artifacts.ShareRestorePart, _ *artifacts.RestorePartSeal) {
			p.Seat = demoSeat(9)
		},
		"issuer holds no seat": func(p *artifacts.ShareRestorePart, _ *artifacts.RestorePartSeal) {
			p.IssuerSignerID = demoLimitsID()
		},
		"issuer holds the requested seat": func(p *artifacts.ShareRestorePart, _ *artifacts.RestorePartSeal) {
			p.Seat = demoSeat(1)
		},
		"version of another vault": func(p *artifacts.ShareRestorePart, _ *artifacts.RestorePartSeal) {
			p.VaultID = testUUID(t, 0x71)
		},
		"invalid version": func(_ *artifacts.ShareRestorePart, s *artifacts.RestorePartSeal) {
			s.Version.ExpiresAtUnixMs = s.Version.CreatedAtUnixMs
		},
		"empty partial":     func(_ *artifacts.ShareRestorePart, s *artifacts.RestorePartSeal) { s.Partial = nil },
		"1025-byte partial": func(_ *artifacts.ShareRestorePart, s *artifacts.RestorePartSeal) { s.Partial = make([]byte, 1025) },
		"nil message id":    func(_ *artifacts.ShareRestorePart, s *artifacts.RestorePartSeal) { s.MessageID = uuid.Nil },
		"empty suite":       func(_ *artifacts.ShareRestorePart, s *artifacts.RestorePartSeal) { s.Suite = "" },
		"expiry at creation": func(p *artifacts.ShareRestorePart, s *artifacts.RestorePartSeal) {
			s.ExpiresAtUnixMs = p.CreatedAtUnixMs
		},
		"refusal with a part": func(p *artifacts.ShareRestorePart, _ *artifacts.RestorePartSeal) {
			p.Refusal = artifacts.RestoreRefusalNoSeat
		},
		"nil attempt":           func(p *artifacts.ShareRestorePart, _ *artifacts.RestorePartSeal) { p.AttemptID = uuid.Nil },
		"malformed backup hash": func(p *artifacts.ShareRestorePart, _ *artifacts.RestorePartSeal) { p.BackupHash = "sha256:00" },
	} {
		fields := demoRestorePartFields(t, demoOwnerID())
		seal := demoRestoreSeal(t, demoRestoreVersion(t), demoOwnerID())
		seal.Version.Participants = append([]artifacts.Participant(nil), seal.Version.Participants...)
		edit(&fields, &seal)

		got, err := artifacts.NewShareRestorePart(rand.Reader, ownerPriv, fields, seal)
		require.ErrorIs(t, err, artifacts.ErrInvalid, name)
		require.Nil(t, got, name)
	}

	// The issuer's own key must be the one the version records for it.
	_, strangerPriv := keypairFromSeed(t, 0x77)
	got, err := artifacts.NewShareRestorePart(rand.Reader, strangerPriv,
		demoRestorePartFields(t, demoOwnerID()), demoRestoreSeal(t, demoRestoreVersion(t), demoOwnerID()))
	require.ErrorIs(t, err, artifacts.ErrInvalid, "issuer key not the recorded one")
	require.Nil(t, got)

	got, err = artifacts.NewShareRestorePart(rand.Reader, identity.PrivateKey{1, 2, 3},
		demoRestorePartFields(t, demoOwnerID()), demoRestoreSeal(t, demoRestoreVersion(t), demoOwnerID()))
	require.ErrorIs(t, err, artifacts.ErrInvalid, "malformed issuer key")
	require.Nil(t, got)
}

// TestShareRestorePartRefusesAnMPCEnvelopeInside: an issuer-signed part
// whose envelope is a round message with exactly the restore header is
// refused when opened, at the envelope signature.
func TestShareRestorePartRefusesAnMPCEnvelopeInside(t *testing.T) {
	t.Parallel()

	ownerPub, ownerPriv := keypairFromSeed(t, demoOwnerSeed)
	recipientPub, recipientPriv := newcomerEncryptionKey(t, demoNewcomerSeed)

	p := demoRestorePart(t, demoOwnerID())

	mpc, err := envelope.Seal(rand.Reader, p.Part.Header, ownerPriv, recipientPub, demoPartial(demoOwnerID()))
	require.NoError(t, err)

	p.Part = mpc
	resignRestorePart(t, p, ownerPriv)
	require.NoError(t, p.Verify(ownerPub), "the artifact itself is well formed and signed")

	_, err = p.Open(ownerPub, recipientPriv)
	require.ErrorIs(t, err, envelope.ErrSignatureInvalid)
}

// TestRestorePartEnvelopeCannotBeRelayedAsMPC: the envelope of a part does
// not open as a round message.
func TestRestorePartEnvelopeCannotBeRelayedAsMPC(t *testing.T) {
	t.Parallel()

	ownerPub, _ := keypairFromSeed(t, demoOwnerSeed)
	_, recipientPriv := newcomerEncryptionKey(t, demoNewcomerSeed)

	_, err := envelope.Open(demoRestorePart(t, demoOwnerID()).Part, ownerPub, recipientPriv)
	require.ErrorIs(t, err, envelope.ErrSignatureInvalid)
}

func TestShareRestorePartVerifyRejects(t *testing.T) {
	t.Parallel()

	ownerPub, ownerPriv := keypairFromSeed(t, demoOwnerSeed)

	for name, mutate := range map[string]func(*artifacts.ShareRestorePart){
		"header account":       func(p *artifacts.ShareRestorePart) { p.Part.Header.AccountID = testUUID(t, 0x71) },
		"header manifest hash": func(p *artifacts.ShareRestorePart) { p.Part.Header.AccountManifestHash = demoVault().Hash() },
		"header key epoch":     func(p *artifacts.ShareRestorePart) { p.Part.Header.KeyEpoch++ },
		"header attempt":       func(p *artifacts.ShareRestorePart) { p.Part.Header.AttemptID = testUUID(t, 0x72) },
		"header created at":    func(p *artifacts.ShareRestorePart) { p.Part.Header.CreatedAtUnixMs++ },
		"sender not issuer":    func(p *artifacts.ShareRestorePart) { p.Part.Header.SenderSignerID = demoManagerID() },
		"header recipient":     func(p *artifacts.ShareRestorePart) { p.Part.Header.RecipientSignerID = demoManagerID() },
		"artifact recipient":   func(p *artifacts.ShareRestorePart) { p.RecipientSignerID = demoManagerID() },
		"nil recipient": func(p *artifacts.ShareRestorePart) {
			p.RecipientSignerID = uuid.Nil
			p.Part.Header.RecipientSignerID = uuid.Nil
		},
		"recipient is issuer": func(p *artifacts.ShareRestorePart) {
			p.RecipientSignerID = demoOwnerID()
			p.Part.Header.RecipientSignerID = demoOwnerID()
		},
		"round 1":            func(p *artifacts.ShareRestorePart) { p.Part.Header.Round = 1 },
		"sequence 1":         func(p *artifacts.ShareRestorePart) { p.Part.Header.Sequence = 1 },
		"nil message id":     func(p *artifacts.ShareRestorePart) { p.Part.Header.MessageID = uuid.Nil },
		"empty suite":        func(p *artifacts.ShareRestorePart) { p.Part.Header.Suite = "" },
		"expiry at creation": func(p *artifacts.ShareRestorePart) { p.Part.Header.ExpiresAtUnixMs = p.CreatedAtUnixMs },
		"refusal together with part": func(p *artifacts.ShareRestorePart) {
			p.Refusal, p.RecipientSignerID = artifacts.RestoreRefusalNoSeat, uuid.Nil
		},
		"neither refusal nor part": func(p *artifacts.ShareRestorePart) { p.Part = nil },
		"refusal unknown": func(p *artifacts.ShareRestorePart) {
			p.Part, p.RecipientSignerID, p.Refusal = nil, uuid.Nil, "unknown"
		},
		"refusal with a recipient": func(p *artifacts.ShareRestorePart) {
			p.Part, p.Refusal = nil, artifacts.RestoreRefusalNoSeat
		},
		"31-byte encapsulation":    func(p *artifacts.ShareRestorePart) { p.Part.Encapsulation = make([]byte, 31) },
		"16-byte ciphertext":       func(p *artifacts.ShareRestorePart) { p.Part.Ciphertext = make([]byte, 16) },
		"1041-byte ciphertext":     func(p *artifacts.ShareRestorePart) { p.Part.Ciphertext = make([]byte, 1041) },
		"63-byte sender signature": func(p *artifacts.ShareRestorePart) { p.Part.SenderSignature = make([]byte, 63) },
		"bad seat":                 func(p *artifacts.ShareRestorePart) { p.Seat = "party1" },
		"malformed backup hash":    func(p *artifacts.ShareRestorePart) { p.BackupHash = upperHash(p.BackupHash) },
		"malformed manifest hash": func(p *artifacts.ShareRestorePart) {
			p.AccountManifestHash, p.Part.Header.AccountManifestHash = "", ""
		},
		// A restore continues a certificate, so it is never at the epoch of
		// an account's first one.
		"key epoch 0": func(p *artifacts.ShareRestorePart) { p.KeyEpoch, p.Part.Header.KeyEpoch = 0, 0 },
		"refusal at key epoch 0": func(p *artifacts.ShareRestorePart) {
			p.Part, p.RecipientSignerID, p.Refusal = nil, uuid.Nil, artifacts.RestoreRefusalNoSeat
			p.KeyEpoch = 0
		},
		"nil vault":   func(p *artifacts.ShareRestorePart) { p.VaultID = uuid.Nil },
		"nil account": func(p *artifacts.ShareRestorePart) { p.AccountID, p.Part.Header.AccountID = uuid.Nil, uuid.Nil },
		"nil attempt": func(p *artifacts.ShareRestorePart) { p.AttemptID, p.Part.Header.AttemptID = uuid.Nil, uuid.Nil },
		"nil issuer": func(p *artifacts.ShareRestorePart) {
			p.IssuerSignerID, p.Part.Header.SenderSignerID = uuid.Nil, uuid.Nil
		},
	} {
		p := demoRestorePart(t, demoOwnerID())
		mutate(p)
		resignRestorePart(t, p, ownerPriv)

		require.ErrorIs(t, p.Verify(ownerPub), artifacts.ErrInvalid, name)
	}

	// The boundary lengths a well-formed part may have.
	for name, size := range map[string]int{"17-byte ciphertext": 17, "1040-byte ciphertext": 1040} {
		p := demoRestorePart(t, demoOwnerID())
		p.Part.Ciphertext = make([]byte, size)
		resignRestorePart(t, p, ownerPriv)
		require.NoError(t, p.Verify(ownerPub), name)
	}

	p := demoRestorePart(t, demoOwnerID())
	p.Version = 2
	require.ErrorIs(t, p.Verify(ownerPub), artifacts.ErrUnsupported)

	// An envelope header of another layout or signer protocol is reported as
	// the decoder reports it.
	for name, mutate := range map[string]func(*artifacts.ShareRestorePart){
		"header layout":   func(p *artifacts.ShareRestorePart) { p.Part.Header.Version = 2 },
		"header protocol": func(p *artifacts.ShareRestorePart) { p.Part.Header.ProtocolVersion = 9 },
	} {
		p := demoRestorePart(t, demoOwnerID())
		mutate(p)
		resignRestorePart(t, p, ownerPriv)

		err := p.Verify(ownerPub)
		require.ErrorIs(t, err, artifacts.ErrUnsupported, name)
		require.NotErrorIs(t, err, artifacts.ErrInvalid, name)
	}

	var none *artifacts.ShareRestorePart
	require.ErrorIs(t, none.Verify(ownerPub), artifacts.ErrInvalid)

	_, err := none.Open(ownerPub, nil)
	require.ErrorIs(t, err, artifacts.ErrInvalid)
}

func TestShareRestorePartOpenWithAnotherRecipientKeyFails(t *testing.T) {
	t.Parallel()

	ownerPub, _ := keypairFromSeed(t, demoOwnerSeed)
	_, otherPriv := newcomerEncryptionKey(t, 0x51)

	_, err := demoRestorePart(t, demoOwnerID()).Open(ownerPub, otherPriv)
	require.ErrorIs(t, err, envelope.ErrDecryptionFailed)
}

func TestShareRestorePartOpenRefuses(t *testing.T) {
	t.Parallel()

	ownerPub, _ := keypairFromSeed(t, demoOwnerSeed)
	managerPub, _ := keypairFromSeed(t, demoManagerSeed)
	_, recipientPriv := newcomerEncryptionKey(t, demoNewcomerSeed)

	_, err := demoRestorePart(t, demoOwnerID()).Open(managerPub, recipientPriv)
	require.ErrorIs(t, err, artifacts.ErrSignatureInvalid, "another issuer key")

	_, err = demoRestoreRefusal(t, demoOwnerID(), artifacts.RestoreRefusalCopyUnknown).Open(ownerPub, recipientPriv)
	require.ErrorIs(t, err, artifacts.ErrInvalid, "a refusal carries nothing to open")
}

func TestShareRestorePartSignatureCoversEveryField(t *testing.T) {
	t.Parallel()

	ownerPub, _ := keypairFromSeed(t, demoOwnerSeed)

	for name, mutate := range map[string]func(*artifacts.ShareRestorePart){
		"seat":        func(p *artifacts.ShareRestorePart) { p.Seat = demoSeat(3) },
		"backup hash": func(p *artifacts.ShareRestorePart) { p.BackupHash = demoVault().Hash() },
		"key epoch":   func(p *artifacts.ShareRestorePart) { p.KeyEpoch++; p.Part.Header.KeyEpoch++ },
		"issuer": func(p *artifacts.ShareRestorePart) {
			p.IssuerSignerID = demoManagerID()
			p.Part.Header.SenderSignerID = demoManagerID()
		},
		"vault":            func(p *artifacts.ShareRestorePart) { p.VaultID = testUUID(t, 0x71) },
		"created at":       func(p *artifacts.ShareRestorePart) { p.CreatedAtUnixMs++; p.Part.Header.CreatedAtUnixMs++ },
		"message id":       func(p *artifacts.ShareRestorePart) { p.Part.Header.MessageID = testUUID(t, 0x73) },
		"expiry":           func(p *artifacts.ShareRestorePart) { p.Part.Header.ExpiresAtUnixMs++ },
		"ciphertext":       func(p *artifacts.ShareRestorePart) { p.Part.Ciphertext[0] ^= 0xFF },
		"encapsulation":    func(p *artifacts.ShareRestorePart) { p.Part.Encapsulation[0] ^= 0xFF },
		"sender signature": func(p *artifacts.ShareRestorePart) { p.Part.SenderSignature[0] ^= 0xFF },
		"account": func(p *artifacts.ShareRestorePart) {
			p.AccountID = testUUID(t, 0x72)
			p.Part.Header.AccountID = p.AccountID
		},
		"manifest hash": func(p *artifacts.ShareRestorePart) {
			p.AccountManifestHash = demoAccountManifest().Hash()
			p.Part.Header.AccountManifestHash = p.AccountManifestHash
		},
		"attempt": func(p *artifacts.ShareRestorePart) {
			p.AttemptID = testUUID(t, 0x74)
			p.Part.Header.AttemptID = p.AttemptID
		},
		"recipient": func(p *artifacts.ShareRestorePart) {
			p.RecipientSignerID = demoManagerID()
			p.Part.Header.RecipientSignerID = demoManagerID()
		},
		"suite": func(p *artifacts.ShareRestorePart) { p.Part.Header.Suite = protocol.SuiteCBMPCEddsaMPACv1 },
	} {
		p := demoRestorePart(t, demoOwnerID())
		mutate(p)
		require.ErrorIs(t, p.Verify(ownerPub), artifacts.ErrSignatureInvalid, name)
	}

	refusal := demoRestoreRefusal(t, demoOwnerID(), artifacts.RestoreRefusalCopyUnknown)
	refusal.Refusal = artifacts.RestoreRefusalCopyMismatch
	require.ErrorIs(t, refusal.Verify(ownerPub), artifacts.ErrSignatureInvalid, "refusal")
}

func TestEveryRestoreRefusalCodeVerifies(t *testing.T) {
	t.Parallel()

	ownerPub, _ := keypairFromSeed(t, demoOwnerSeed)

	codes := map[artifacts.RestoreRefusal]string{
		artifacts.RestoreRefusalVersionNotCurrent: "version_not_current",
		artifacts.RestoreRefusalNoSeat:            "no_seat",
		artifacts.RestoreRefusalHolderUnchanged:   "holder_unchanged",
		artifacts.RestoreRefusalHolderNotEligible: "holder_not_eligible",
		artifacts.RestoreRefusalCopyUnknown:       "copy_unknown",
		artifacts.RestoreRefusalCopyMismatch:      "copy_mismatch",
		artifacts.RestoreRefusalNotALeaf:          "not_a_leaf",
	}
	require.Len(t, codes, 7)

	for code, want := range codes {
		require.Equal(t, want, string(code))

		p := demoRestoreRefusal(t, demoOwnerID(), code)
		require.Nil(t, p.Part)
		require.Equal(t, uuid.Nil, p.RecipientSignerID)
		require.NoError(t, p.Verify(ownerPub), want)
	}

	fields := demoRestorePartFields(t, demoOwnerID())
	fields.Refusal = artifacts.RestoreRefusalNoSeat
	_, err := artifacts.NewShareRestoreRefusal(demoSignerPrivateKeys(t)[demoOwnerID()], fields)
	require.ErrorIs(t, err, artifacts.ErrInvalid, "a refusal names no recipient")

	fields.RecipientSignerID = uuid.Nil
	fields.Refusal = ""
	_, err = artifacts.NewShareRestoreRefusal(demoSignerPrivateKeys(t)[demoOwnerID()], fields)
	require.ErrorIs(t, err, artifacts.ErrInvalid, "a refusal needs a code")
}

func TestShareRestorePartDecodeRoundTrips(t *testing.T) {
	t.Parallel()

	ownerPub, _ := keypairFromSeed(t, demoOwnerSeed)

	for name, want := range map[string]*artifacts.ShareRestorePart{
		"part":    demoRestorePart(t, demoOwnerID()),
		"refusal": demoRestoreRefusal(t, demoOwnerID(), artifacts.RestoreRefusalNotALeaf),
	} {
		encoded := want.Canonical()

		got, err := artifacts.DecodeShareRestorePart(encoded)
		require.NoError(t, err, name)
		require.Nil(t, got.IdentitySignature, name)

		got.IdentitySignature = want.IdentitySignature
		require.Equal(t, want, got, name)
		require.NoError(t, got.Verify(ownerPub), name)

		// The decoded value owns its bytes.
		for i := range encoded {
			encoded[i] = 0
		}

		require.NoError(t, got.Verify(ownerPub), name)
	}
}

func TestDecodeShareRestorePartRejects(t *testing.T) {
	t.Parallel()

	p := demoRestorePart(t, demoOwnerID())
	valid := p.Canonical()

	other := *p
	other.Version = 2
	_, err := artifacts.DecodeShareRestorePart(other.Canonical())
	require.ErrorIs(t, err, artifacts.ErrUnsupported, "another layout")

	withEnvelope := func(edit func(e *envelope.Envelope)) []byte {
		q := *demoRestorePart(t, demoOwnerID())
		env := *q.Part
		edit(&env)
		q.Part = &env

		return q.Canonical()
	}

	for name, raw := range map[string][]byte{
		"empty":            {},
		"trailing byte":    append(bytes.Clone(valid), 0x00),
		"truncated":        valid[:len(valid)-3],
		"long ciphertext":  withEnvelope(func(e *envelope.Envelope) { e.Ciphertext = make([]byte, 1041) }),
		"long encapsulate": withEnvelope(func(e *envelope.Envelope) { e.Encapsulation = make([]byte, 33) }),
		"long signature":   withEnvelope(func(e *envelope.Envelope) { e.SenderSignature = make([]byte, 65) }),
		// Every inner field is within its own bound; only the whole is too long.
		"oversized envelope field": withEnvelope(func(e *envelope.Envelope) {
			e.Header.Suite = protocol.Suite(bytes.Repeat([]byte{'s'}, 4096))
		}),
		"part field not an envelope": canonical.New().
			Uint64(artifacts.ShareRestorePartVersion).Bytes(p.VaultID[:]).Bytes(p.AccountID[:]).
			String(p.AccountManifestHash).Uint64(p.KeyEpoch).String(p.Seat).Bytes(p.AttemptID[:]).
			String(p.BackupHash).Bytes(p.IssuerSignerID[:]).Bytes(p.RecipientSignerID[:]).String("").
			Bytes([]byte("not an envelope")).Int64(p.CreatedAtUnixMs).Finish(),
	} {
		got, err := artifacts.DecodeShareRestorePart(raw)
		require.ErrorIs(t, err, artifacts.ErrInvalid, name)
		require.Nil(t, got, name)
	}

	unknownHeader := withEnvelope(func(e *envelope.Envelope) { e.Header.Version = 2 })
	_, err = artifacts.DecodeShareRestorePart(unknownHeader)
	require.ErrorIs(t, err, artifacts.ErrUnsupported, "unknown envelope header layout")
	require.NotErrorIs(t, err, artifacts.ErrInvalid, "unknown envelope header layout")

	unknownProtocol := withEnvelope(func(e *envelope.Envelope) { e.Header.ProtocolVersion = 9 })
	_, err = artifacts.DecodeShareRestorePart(unknownProtocol)
	require.ErrorIs(t, err, artifacts.ErrUnsupported, "unknown envelope signer protocol")
	require.NotErrorIs(t, err, artifacts.ErrInvalid, "unknown envelope signer protocol")
}

// demoRestoreContext is the newcomer's context for the demo restore.
func demoRestoreContext(t *testing.T) artifacts.RestoreContext {
	t.Helper()

	return artifacts.RestoreContext{
		VaultID:             demoVaultID(),
		VaultHash:           demoRestoreVersion(t).Hash(),
		AccountID:           demoAccountID(),
		AccountManifestHash: demoRestoreManifestHash(t),
		KeyEpoch:            demoRestoreKeyEpoch,
		Seat:                demoSeat(2),
		AttemptID:           demoRestoreAttemptID(),
		BackupHash:          demoRestoreBackupHash(t),
		RecipientSignerID:   newcomerID(t),
	}
}

// demoIssuerKeys are the identity public keys of the demo restore's
// issuers.
func demoIssuerKeys(t *testing.T) map[uuid.UUID]identity.PublicKey {
	t.Helper()

	ownerPub, _ := keypairFromSeed(t, demoOwnerSeed)
	managerPub, _ := keypairFromSeed(t, demoManagerSeed)

	return map[uuid.UUID]identity.PublicKey{demoOwnerID(): ownerPub, demoManagerID(): managerPub}
}

// editedRestorePart is issuer's demo part with edit applied to the artifact
// (and, where the edit says so, to its envelope header) and re-signed by
// the issuer, so only the edited value differs.
func editedRestorePart(
	t *testing.T, issuer uuid.UUID, edit func(*artifacts.ShareRestorePart),
) *artifacts.ShareRestorePart {
	t.Helper()

	p := demoRestorePart(t, issuer)
	edit(p)
	resignRestorePart(t, p, demoSignerPrivateKeys(t)[issuer])

	return p
}

// restoreCheck is one CheckParts input: the version, the context, the
// parts and the issuer keys.
type restoreCheck struct {
	version artifacts.VaultManifest
	context artifacts.RestoreContext
	parts   []*artifacts.ShareRestorePart
	keys    map[uuid.UUID]identity.PublicKey
}

func demoRestoreCheck(t *testing.T) restoreCheck {
	t.Helper()

	return restoreCheck{
		version: demoRestoreVersion(t),
		context: demoRestoreContext(t),
		parts:   []*artifacts.ShareRestorePart{demoRestorePart(t, demoManagerID()), demoRestorePart(t, demoOwnerID())},
		keys:    demoIssuerKeys(t),
	}
}

func TestRestoreContextCheckPartsPasses(t *testing.T) {
	t.Parallel()

	check := demoRestoreCheck(t)

	leaves, err := check.context.CheckParts(check.version, check.parts, check.keys)
	require.NoError(t, err)
	require.Len(t, leaves, 2)
	require.Equal(t, demoSeat(1), leaves[0].Seat, "ascending by seat, not by input order")
	require.Equal(t, demoOwnerID(), leaves[0].Part.IssuerSignerID)
	require.Equal(t, demoSeat(3), leaves[1].Seat)
	require.Equal(t, demoManagerID(), leaves[1].Part.IssuerSignerID)

	one, err := check.context.CheckParts(check.version, check.parts[:1], check.keys)
	require.NoError(t, err, "how many parts are enough is the caller's question")
	require.Len(t, one, 1)
}

func TestRestoreContextCheckParts(t *testing.T) {
	t.Parallel()

	otherVersion := restoreVersionWith(t, 0x51)
	partFor := func(p artifacts.ShareRestorePart, seal artifacts.RestorePartSeal) *artifacts.ShareRestorePart {
		got, err := artifacts.NewShareRestorePart(rand.Reader, demoSignerPrivateKeys(t)[p.IssuerSignerID], p, seal)
		require.NoError(t, err)

		return got
	}
	ownerFields := func(edit func(*artifacts.ShareRestorePart)) artifacts.ShareRestorePart {
		fields := demoRestorePartFields(t, demoOwnerID())
		edit(&fields)

		return fields
	}
	demoSealOwner := func() artifacts.RestorePartSeal {
		return demoRestoreSeal(t, demoRestoreVersion(t), demoOwnerID())
	}
	strangerPub, _ := keypairFromSeed(t, 0x77)

	invalid := map[string]func(*restoreCheck){
		"a refusal": func(check *restoreCheck) {
			check.parts[1] = demoRestoreRefusal(t, demoOwnerID(), artifacts.RestoreRefusalCopyUnknown)
		},
		"another vault": func(check *restoreCheck) {
			check.parts[1] = editedRestorePart(t, demoOwnerID(), func(p *artifacts.ShareRestorePart) {
				p.VaultID = testUUID(t, 0x71)
			})
		},
		"another account": func(check *restoreCheck) {
			check.parts[1] = partFor(
				ownerFields(func(p *artifacts.ShareRestorePart) { p.AccountID = testUUID(t, 0x72) }),
				demoSealOwner(),
			)
		},
		"another manifest hash": func(check *restoreCheck) {
			check.parts[1] = partFor(ownerFields(func(p *artifacts.ShareRestorePart) {
				p.AccountManifestHash = demoAccountManifest().Hash()
			}), demoSealOwner())
		},
		"another key epoch": func(check *restoreCheck) {
			check.parts[1] = partFor(
				ownerFields(func(p *artifacts.ShareRestorePart) { p.KeyEpoch = 2 }),
				demoSealOwner(),
			)
		},
		"another seat": func(check *restoreCheck) {
			check.parts[1] = partFor(ownerFields(func(p *artifacts.ShareRestorePart) { p.Seat = demoSeat(3) }),
				func() artifacts.RestorePartSeal {
					seal := demoSealOwner()
					seal.Recipient = managerEncryptionKeyOf(t, &seal.Version)

					return seal
				}())
		},
		"another seat, same recipient": func(check *restoreCheck) {
			check.parts[1] = editedRestorePart(t, demoOwnerID(), func(p *artifacts.ShareRestorePart) {
				p.Seat = demoSeat(3)
			})
		},
		"another attempt": func(check *restoreCheck) {
			check.parts[1] = partFor(
				ownerFields(func(p *artifacts.ShareRestorePart) { p.AttemptID = testUUID(t, 0x74) }),
				demoSealOwner(),
			)
		},
		"another backup": func(check *restoreCheck) {
			check.parts[1] = partFor(ownerFields(func(p *artifacts.ShareRestorePart) {
				p.BackupHash = demoShareBackup(t, demoOwnerID(), demoSeat(1)).Hash()
			}), demoSealOwner())
		},
		"another recipient": func(check *restoreCheck) {
			seal := demoSealOwner()
			seal.Version = otherVersion
			seal.Recipient, _ = newcomerEncryptionKey(t, 0x51)
			check.parts[1] = partFor(demoRestorePartFields(t, demoOwnerID()), seal)
		},
		"two parts from one issuer": func(check *restoreCheck) { check.parts[0] = demoRestorePart(t, demoOwnerID()) },
		"a part issued by the recipient": func(check *restoreCheck) {
			check.parts[1] = newcomerSelfPart(t)
			check.keys = maps.Clone(check.keys)
			check.keys[newcomerID(t)] = publicOf(t, newcomerIdentityKey(t))
		},
		"an issuer holding no seat": func(check *restoreCheck) {
			check.parts[1] = editedRestorePart(t, demoOwnerID(), func(p *artifacts.ShareRestorePart) {
				p.IssuerSignerID = demoLimitsID()
				p.Part.Header.SenderSignerID = demoLimitsID()
			})
			check.keys = maps.Clone(check.keys)
			check.keys[demoLimitsID()] = demoIssuerKeys(t)[demoOwnerID()]
		},
		"a context seat that is not the recipient's": func(check *restoreCheck) { check.context.Seat = demoSeat(3) },
		"a context recipient that does not hold the seat": func(check *restoreCheck) {
			// The parts agree with the context, so only the version's holder
			// of the seat tells the recipient is wrong.
			check.context.RecipientSignerID = demoLimitsID()
			for i, issuer := range []uuid.UUID{demoManagerID(), demoOwnerID()} {
				check.parts[i] = editedRestorePart(t, issuer, func(p *artifacts.ShareRestorePart) {
					p.RecipientSignerID, p.Part.Header.RecipientSignerID = demoLimitsID(), demoLimitsID()
				})
			}
		},
		"a version whose hash is not the context's": func(check *restoreCheck) {
			check.context.VaultHash = otherVersion.Hash()
		},
		"a context of another vault": func(check *restoreCheck) { check.context.VaultID = testUUID(t, 0x71) },
		// The context names the version's own hash in the next two, so only
		// the version's vault id and its validity are left to refuse it.
		"a version of another vault": func(check *restoreCheck) {
			check.version.VaultID = testUUID(t, 0x71)
			check.context.VaultHash = check.version.Hash()
		},
		"an invalid version": func(check *restoreCheck) {
			check.version.ExpiresAtUnixMs = check.version.CreatedAtUnixMs
			check.context.VaultHash = check.version.Hash()
		},
		"a nil part":    func(check *restoreCheck) { check.parts[1] = nil },
		"an empty list": func(check *restoreCheck) { check.parts = nil },
		"a short key": func(check *restoreCheck) {
			check.keys = map[uuid.UUID]identity.PublicKey{
				demoOwnerID():   {1},
				demoManagerID(): check.keys[demoManagerID()],
			}
		},
		"a context of another account": func(check *restoreCheck) {
			check.context.AccountID = testUUID(t, 0x72)
		},
	}

	for name, edit := range invalid {
		check := demoRestoreCheck(t)
		edit(&check)

		got, err := check.context.CheckParts(check.version, check.parts, check.keys)
		require.ErrorIs(t, err, artifacts.ErrInvalid, name)
		require.Nil(t, got, name)
	}

	forged := map[string]func(*restoreCheck){
		"an issuer key missing": func(check *restoreCheck) {
			check.keys = map[uuid.UUID]identity.PublicKey{demoManagerID(): check.keys[demoManagerID()]}
		},
		"an issuer key with another fingerprint": func(check *restoreCheck) {
			check.keys = map[uuid.UUID]identity.PublicKey{
				demoOwnerID():   strangerPub,
				demoManagerID(): check.keys[demoManagerID()],
			}
		},
		"an issuer key of another issuer": func(check *restoreCheck) {
			check.keys = map[uuid.UUID]identity.PublicKey{
				demoOwnerID(): check.keys[demoManagerID()], demoManagerID(): check.keys[demoManagerID()],
			}
		},
		"a part signed by a key the version does not record": func(check *restoreCheck) {
			_, strangerPriv := keypairFromSeed(t, 0x77)
			check.parts[1] = demoRestorePart(t, demoOwnerID())
			resignRestorePart(t, check.parts[1], strangerPriv)
			check.keys = map[uuid.UUID]identity.PublicKey{
				demoOwnerID(): strangerPub, demoManagerID(): check.keys[demoManagerID()],
			}
		},
		"a corrupted part signature": func(check *restoreCheck) {
			check.parts[1] = demoRestorePart(t, demoOwnerID())
			check.parts[1].IdentitySignature[0] ^= 0xFF
		},
	}

	for name, edit := range forged {
		check := demoRestoreCheck(t)
		edit(&check)

		got, err := check.context.CheckParts(check.version, check.parts, check.keys)
		require.ErrorIs(t, err, artifacts.ErrSignatureInvalid, name)
		require.Nil(t, got, name)
	}
}

// managerEncryptionKeyOf gives the manager of version a real encryption key
// and returns it: the demo manager's recorded fingerprint has no key behind
// it.
func managerEncryptionKeyOf(t *testing.T, version *artifacts.VaultManifest) envelope.EncryptionPublicKey {
	t.Helper()

	pub, _ := newcomerEncryptionKey(t, 0x52)
	version.Participants = append([]artifacts.Participant(nil), version.Participants...)

	for i := range version.Participants {
		if version.Participants[i].SignerID == demoManagerID() {
			version.Participants[i].EncryptionKeyFingerprint = pub.Fingerprint()
		}
	}

	require.NoError(t, version.Validate())

	return pub
}

// newcomerIdentityKey is the newcomer's identity private key.
func newcomerIdentityKey(t *testing.T) identity.PrivateKey {
	t.Helper()

	_, priv := newHolder(t, demoNewcomerSeed)

	return priv
}

// newcomerSelfPart is a well-formed part the newcomer signs for its own
// seat, built by hand because NewShareRestorePart refuses it.
func newcomerSelfPart(t *testing.T) *artifacts.ShareRestorePart {
	t.Helper()

	p := demoRestorePart(t, demoOwnerID())
	p.IssuerSignerID = newcomerID(t)
	p.Part.Header.SenderSignerID = newcomerID(t)
	p.RecipientSignerID = demoManagerID()
	p.Part.Header.RecipientSignerID = demoManagerID()
	resignRestorePart(t, p, newcomerIdentityKey(t))

	require.NoError(t, p.Verify(publicOf(t, newcomerIdentityKey(t))))

	return p
}

type restoreVectorHeader struct {
	Version             uint64 `json:"version"`
	ProtocolVersion     uint64 `json:"protocol_version"`
	MessageID           string `json:"message_id"`
	AccountID           string `json:"account_id"`
	AccountManifestHash string `json:"account_manifest_hash"`
	KeyEpoch            uint64 `json:"key_epoch"`
	AttemptID           string `json:"attempt_id"`
	Suite               string `json:"suite"`
	SenderSignerID      string `json:"sender_signer_id"`
	RecipientSignerID   string `json:"recipient_signer_id"`
	Round               uint64 `json:"round"`
	Sequence            uint64 `json:"sequence"`
	CreatedAtUnixMs     int64  `json:"created_at_unix_ms"`
	ExpiresAtUnixMs     int64  `json:"expires_at_unix_ms"`
}

type restorePartVectorRecord struct {
	Domain              string               `json:"domain"`
	SeedHex             string               `json:"seed_hex"`
	IdentityPublicKey   string               `json:"identity_public_key_hex"`
	Version             uint64               `json:"version"`
	VaultID             string               `json:"vault_id"`
	AccountID           string               `json:"account_id"`
	AccountManifestHash string               `json:"account_manifest_hash"`
	KeyEpoch            uint64               `json:"key_epoch"`
	Seat                string               `json:"seat"`
	AttemptID           string               `json:"attempt_id"`
	BackupHash          string               `json:"backup_hash"`
	IssuerSignerID      string               `json:"issuer_signer_id"`
	RecipientSignerID   string               `json:"recipient_signer_id"`
	Refusal             string               `json:"refusal"`
	CreatedAtUnixMs     int64                `json:"created_at_unix_ms"`
	CanonicalHex        string               `json:"canonical_hex"`
	SignatureHex        string               `json:"identity_signature_hex"`
	EnvelopeDomain      string               `json:"envelope_domain"`
	Header              *restoreVectorHeader `json:"header"`
	HeaderCanonicalHex  string               `json:"header_canonical_hex"`
	EncapsulationHex    string               `json:"encapsulation_hex"`
	CiphertextHex       string               `json:"ciphertext_hex"`
	SenderSignatureHex  string               `json:"sender_signature_hex"`
	EnvelopeNote        string               `json:"envelope_note"`
	PartialHex          string               `json:"partial_hex"`
	RecipientSeedHex    string               `json:"recipient_encryption_seed_hex"`
	RecipientPublicHex  string               `json:"recipient_encryption_public_key_hex"`
}

type restorePartVectorFile struct {
	Note             string                  `json:"note"`
	Warning          string                  `json:"warning"`
	RestoreVaultHash string                  `json:"restore_vault_hash"`
	SealedPart       restorePartVectorRecord `json:"sealed_part"`
	RefusedPart      restorePartVectorRecord `json:"refused_part"`
}

// restorePartFromRecord rebuilds the unsigned part a record describes,
// with the envelope it records, if any.
func restorePartFromRecord(t *testing.T, rec restorePartVectorRecord) artifacts.ShareRestorePart {
	t.Helper()

	p := artifacts.ShareRestorePart{
		Version:             rec.Version,
		VaultID:             uuid.MustParse(rec.VaultID),
		AccountID:           uuid.MustParse(rec.AccountID),
		AccountManifestHash: rec.AccountManifestHash,
		KeyEpoch:            rec.KeyEpoch,
		Seat:                rec.Seat,
		AttemptID:           uuid.MustParse(rec.AttemptID),
		BackupHash:          rec.BackupHash,
		IssuerSignerID:      uuid.MustParse(rec.IssuerSignerID),
		RecipientSignerID:   uuid.MustParse(rec.RecipientSignerID),
		Refusal:             artifacts.RestoreRefusal(rec.Refusal),
		Part:                nil,
		CreatedAtUnixMs:     rec.CreatedAtUnixMs,
		IdentitySignature:   nil,
	}

	if rec.Header != nil {
		h := rec.Header
		p.Part = &envelope.Envelope{
			Header: envelope.Header{
				Version:             h.Version,
				ProtocolVersion:     protocol.SignerProtocolVersion(h.ProtocolVersion),
				MessageID:           uuid.MustParse(h.MessageID),
				AccountID:           uuid.MustParse(h.AccountID),
				AccountManifestHash: h.AccountManifestHash,
				KeyEpoch:            h.KeyEpoch,
				AttemptID:           uuid.MustParse(h.AttemptID),
				Suite:               protocol.Suite(h.Suite),
				SenderSignerID:      uuid.MustParse(h.SenderSignerID),
				RecipientSignerID:   uuid.MustParse(h.RecipientSignerID),
				Round:               h.Round,
				Sequence:            h.Sequence,
				CreatedAtUnixMs:     h.CreatedAtUnixMs,
				ExpiresAtUnixMs:     h.ExpiresAtUnixMs,
			},
			Encapsulation:   mustDecodeHex(t, rec.EncapsulationHex),
			Ciphertext:      mustDecodeHex(t, rec.CiphertextHex),
			SenderSignature: mustDecodeHex(t, rec.SenderSignatureHex),
		}
	}

	return p
}

func TestShareRestorePartVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/share_restore_part.json")
	require.NoError(t, err)

	var file restorePartVectorFile

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(&file))
	require.Equal(t, demoRestoreVersion(t).Hash(), file.RestoreVaultHash)

	// The refusal is reproducible from its fields alone.
	refusal := file.RefusedPart
	require.Equal(t, "VKS_SHARE_RESTORE_PART_V1", refusal.Domain)
	require.Nil(t, refusal.Header)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, refusal.SeedHex))
	require.Equal(t, refusal.IdentityPublicKey, hex.EncodeToString(pub))

	refused, err := artifacts.NewShareRestoreRefusal(priv, restorePartFromRecord(t, refusal))
	require.NoError(t, err)
	require.Equal(t, refusal.CanonicalHex, hex.EncodeToString(refused.Canonical()))
	require.Equal(t, refusal.SignatureHex, hex.EncodeToString(refused.IdentitySignature))
	require.Equal(t, demoRestoreRefusal(t, demoOwnerID(), artifacts.RestoreRefusalCopyUnknown), refused,
		"the vector records the refusal this package's fixtures build")

	// The sealed part: everything but the envelope's three recorded byte
	// strings is reproducible, and the envelope opens to the recorded part.
	sealed := file.SealedPart
	require.Equal(t, "VKS_SHARE_RESTORE_PART_V1", sealed.Domain)
	require.Equal(t, "VKS_RESTORE_PART_ENVELOPE_V1", sealed.EnvelopeDomain)
	require.NotNil(t, sealed.Header)

	pub, priv = keypairFromSeed(t, mustSeedByte(t, sealed.SeedHex))
	got := restorePartFromRecord(t, sealed)
	resignRestorePart(t, &got, priv)

	require.Equal(t, sealed.HeaderCanonicalHex, hex.EncodeToString(got.Part.Header.Canonical()))
	require.Equal(t, sealed.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, sealed.SignatureHex, hex.EncodeToString(got.IdentitySignature))
	require.NoError(t, got.Verify(pub))

	fixture := demoRestorePart(t, demoOwnerID())
	require.Equal(t, fixture.Part.Header, got.Part.Header,
		"the vector's header is the one NewShareRestorePart fills for this package's fixture")

	fixture.Part = got.Part
	resignRestorePart(t, fixture, priv)
	require.Equal(t, fixture.Canonical(), got.Canonical())

	recipientPub, recipientPriv := newcomerEncryptionKey(t, mustSeedByte(t, sealed.RecipientSeedHex))
	require.Equal(t, sealed.RecipientPublicHex, hex.EncodeToString(recipientPub))

	partial, err := got.Open(pub, recipientPriv)
	require.NoError(t, err)
	require.Equal(t, sealed.PartialHex, hex.EncodeToString(partial))

	decoded, err := artifacts.DecodeShareRestorePart(mustDecodeHex(t, sealed.CanonicalHex))
	require.NoError(t, err)

	decoded.IdentitySignature = got.IdentitySignature
	require.Equal(t, &got, decoded)
}
