package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
)

// JSON keys only share_restore_part.json and share_restore_attestation.json
// carry.
const (
	keySealedPart          = "sealed_part"
	keyRefusedPart         = "refused_part"
	keyRestored            = "restored"
	keyRefused             = "refused"
	keyEnvelopeDomain      = "envelope_domain"
	keyIssuerSignerID      = "issuer_signer_id"
	keyRefusal             = "refusal"
	keyPartialHex          = "partial_hex"
	keyRecipientSeedHex    = "recipient_encryption_seed_hex"
	keyRecipientEncPubHex  = "recipient_encryption_public_key_hex"
	keyRestoreVaultHash    = "restore_vault_hash"
	keyRestoreEnvelopeNote = "envelope_note"
)

// errRestoreSampleDiverges reports that the recorded restore part sample
// does not open to the recorded decryption part.
var errRestoreSampleDiverges = errors.New("restore part sample does not open to the recorded decryption part")

// The demo restore, matching the artifacts tests' fixture: the newcomer
// takes seat 2 of the demo vault, and the owner sends it its part of the
// limits signer's backup of that seat.
const (
	demoNewcomerIDString         = "019d0000-0000-7000-8000-000000000050"
	demoNewcomerSeed        byte = 0x50
	demoRestoreAttemptID         = "019d0000-0000-7000-8000-0000000000d5"
	demoRestoreMessageID         = "019d0000-0000-7000-8000-0000000000d6"
	demoRestoreKeyEpoch          = 1
	demoRestoreExpiresMs         = 60_000
	demoRestoreDayMs             = 24 * 60 * 60 * 1000
	demoRestoredShareScalar      = 3
	demoRestorePartialBytes      = 32
	demoRestoreSeatNumber        = 2
	demoRestoreManagerIndex      = 2
	demoEncryptionSeedBytes      = 32
)

// The recorded output of one NewShareRestorePart call for the owner's demo
// part. HPKE's ephemeral key pair has no seedable hook (see envelope.json),
// so these are literals; the artifacts test opens them with the recorded
// recipient seed.
const (
	sampleRestoreEncapsulationHex = "7c4c71abfd3e3eb27a8717d115c8278776f0cc8986f667fc47c5e2129e2eba41"
	sampleRestoreCiphertextHex    = "9d85345dd35923156d7033f8f4654df05bead8079a6660da1de86207e4526aa7" +
		"8e2ea5687ecb399f86d3e185bf2264da"
	sampleRestoreSenderSignatureHex = "35c90eb5b29eeb7ee078360d46172089b0453fdb070227ac66ab4eebd18a2b1e" +
		"8923b1304e0b190b52780900654642dbd96577ed97dda8fd1233332377a64c03"
)

const noteShareRestorePart = "Two restore parts of the demo restore: seat 2 of the vault of " +
	"vault_manifest_v2.json is handed to a newcomer (restore_vault_hash names that version), and the " +
	"owner answers for the limits signer's backup of seat 2 in share_backup.json's round. refused_part " +
	"is the owner's refusal with copy_unknown and is fully reproducible. sealed_part carries the owner's " +
	"decryption part sealed to the newcomer: its header, canonical bytes and identity signature are " +
	"reproducible from these fields and the recorded envelope, and the envelope opens with the recorded " +
	"recipient seed to partial_hex."

const noteRestoreEnvelope = "One real sealing output: HPKE draws its ephemeral key internally, so " +
	"encapsulation, ciphertext and sender signature are recorded, not regenerated."

const noteShareRestoreAttestation = "The newcomer's two possible statements about the demo restore of " +
	"share_restore_part.json: restored, with its restored own public share (3·G), and refused with " +
	"backup_invalid, which carries no share. Both are fully reproducible."

// demoNewcomer is the newcomer on seat 2, with its identity and encryption
// public keys.
func demoNewcomer() (artifacts.Participant, envelope.EncryptionPublicKey, error) {
	identityPub, _ := seededIdentity(demoNewcomerSeed)

	encryptionPub, _, err := envelope.GenerateEncryptionKey(
		bytes.NewReader(bytes.Repeat([]byte{demoNewcomerSeed}, demoEncryptionSeedBytes)))
	if err != nil {
		return artifacts.Participant{}, nil, fmt.Errorf("newcomer encryption key: %w", err)
	}

	return artifacts.Participant{
		SignerID:                 mustParseUUID(demoNewcomerIDString),
		Seat:                     demoSeat(demoRestoreSeatNumber),
		IdentityKeyFingerprint:   identityPub.Fingerprint(),
		EncryptionKeyFingerprint: encryptionPub.Fingerprint(),
	}, encryptionPub, nil
}

// demoRestoreVersion is demoVaultV2 with seat 2 handed to the newcomer,
// one version deeper, its window opening 1 ms after the base's and lasting
// one day.
func demoRestoreVersion() (artifacts.VaultManifest, error) {
	base := demoVaultV2()

	newcomer, _, err := demoNewcomer()
	if err != nil {
		return artifacts.VaultManifest{}, err
	}

	owner, manager := base.Participants[0], base.Participants[demoRestoreManagerIndex]
	createdAt := base.CreatedAtUnixMs + 1

	version := artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion2,
		VaultID:           base.VaultID,
		Sequence:          1,
		PreviousVaultHash: base.Hash(),
		Change:            artifacts.ChangeReplacement,
		Participants:      []artifacts.Participant{owner, manager, newcomer},
		AccessRule: accessrule.Rule{
			Required:  []uuid.UUID{owner.SignerID},
			Optional:  []uuid.UUID{manager.SignerID, newcomer.SignerID},
			Threshold: demoThreshold,
		},
		CreatedAtUnixMs: createdAt,
		ExpiresAtUnixMs: createdAt + demoRestoreDayMs,
	}

	err = version.Validate()
	if err != nil {
		return artifacts.VaultManifest{}, fmt.Errorf("demo restore version: %w", err)
	}

	return version, nil
}

// demoRestoreBinding is what every demo restore artifact names: the new
// account manifest hash and the backup being restored.
type demoRestoreBinding struct {
	vaultHash    string
	manifestHash string
	backupHash   string
}

func demoRestoreBindingValues() (demoRestoreBinding, error) {
	version, err := demoRestoreVersion()
	if err != nil {
		return demoRestoreBinding{}, err
	}

	account := demoAccountManifest()
	account.VaultHash = version.Hash()
	account.KeyEpoch = demoRestoreKeyEpoch

	backup, err := demoShareBackup(
		mustParseUUID(demoLimitsIDString), demoSeat(demoRestoreSeatNumber), demoLimitsShareScalar)
	if err != nil {
		return demoRestoreBinding{}, err
	}

	return demoRestoreBinding{
		vaultHash: version.Hash(), manifestHash: account.Hash(), backupHash: backup.Hash(),
	}, nil
}

// demoRestorePartial is the owner's demo decryption part: 0x9a followed by
// the last byte of the owner's id.
func demoRestorePartial() []byte {
	owner := mustParseUUID(demoOwnerIDString)

	return append([]byte{0x9a}, bytes.Repeat([]byte{owner[15]}, demoRestorePartialBytes-1)...)
}

// demoRestorePartFields is the owner's unsigned demo part, with no
// recipient, refusal or envelope.
func demoRestorePartFields(binding demoRestoreBinding) artifacts.ShareRestorePart {
	return artifacts.ShareRestorePart{
		Version:             artifacts.ShareRestorePartVersion,
		VaultID:             mustParseUUID(demoVaultIDString),
		AccountID:           mustParseUUID(demoAccountIDString),
		AccountManifestHash: binding.manifestHash,
		KeyEpoch:            demoRestoreKeyEpoch,
		Seat:                demoSeat(demoRestoreSeatNumber),
		AttemptID:           mustParseUUID(demoRestoreAttemptID),
		BackupHash:          binding.backupHash,
		IssuerSignerID:      mustParseUUID(demoOwnerIDString),
		RecipientSignerID:   uuid.Nil,
		Refusal:             "",
		Part:                nil,
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
		IdentitySignature:   nil,
	}
}

// demoSealedRestorePart is the owner's sealed demo part with the recorded
// envelope, signed by the owner.
func demoSealedRestorePart(binding demoRestoreBinding) (*artifacts.ShareRestorePart, error) {
	ownerPub, ownerPriv := seededIdentity(demoOwnerSeed)

	part := demoRestorePartFields(binding)
	part.RecipientSignerID = mustParseUUID(demoNewcomerIDString)
	part.Part = &envelope.Envelope{
		Header: envelope.Header{
			Version:             envelope.HeaderVersion,
			ProtocolVersion:     protocol.SignerProtocolV2,
			MessageID:           mustParseUUID(demoRestoreMessageID),
			AccountID:           part.AccountID,
			AccountManifestHash: part.AccountManifestHash,
			KeyEpoch:            part.KeyEpoch,
			AttemptID:           part.AttemptID,
			Suite:               protocol.SuiteCBMPCEcdsaMPACv1,
			SenderSignerID:      part.IssuerSignerID,
			RecipientSignerID:   part.RecipientSignerID,
			Round:               0,
			Sequence:            0,
			CreatedAtUnixMs:     part.CreatedAtUnixMs,
			ExpiresAtUnixMs:     part.CreatedAtUnixMs + demoRestoreExpiresMs,
		},
		Encapsulation:   mustHex(sampleRestoreEncapsulationHex),
		Ciphertext:      mustHex(sampleRestoreCiphertextHex),
		SenderSignature: mustHex(sampleRestoreSenderSignatureHex),
	}

	sig, err := identity.Sign(ownerPriv, canonical.DomainShareRestorePart, part.Canonical())
	if err != nil {
		return nil, fmt.Errorf("signing the demo restore part: %w", err)
	}

	part.IdentitySignature = sig

	err = part.Verify(ownerPub)
	if err != nil {
		return nil, fmt.Errorf("demo restore part: %w", err)
	}

	return &part, nil
}

// restorePartRecord is the JSON record of one restore part.
func restorePartRecord(part *artifacts.ShareRestorePart) map[string]any {
	ownerPub, _ := seededIdentity(demoOwnerSeed)

	return map[string]any{
		keyAccountID:            part.AccountID.String(),
		keyAccountManifestHash:  part.AccountManifestHash,
		keyAttemptID:            part.AttemptID.String(),
		keyBackupHash:           part.BackupHash,
		keyCanonicalHex:         hex.EncodeToString(part.Canonical()),
		keyCreatedAtUnixMs:      part.CreatedAtUnixMs,
		keyDomain:               string(canonical.DomainShareRestorePart),
		keyIdentityPublicKeyHex: hex.EncodeToString(ownerPub),
		keyIdentitySignatureHex: hex.EncodeToString(part.IdentitySignature),
		keyIssuerSignerID:       part.IssuerSignerID.String(),
		keyKeyEpoch:             part.KeyEpoch,
		keyRecipientSignerID:    part.RecipientSignerID.String(),
		keyRefusal:              string(part.Refusal),
		keySeat:                 part.Seat,
		keySeedHex:              seededHex(demoOwnerSeed),
		keyVaultID:              part.VaultID.String(),
		keyVersion:              part.Version,
	}
}

// restoreEnvelopeRecord adds the envelope of part, the recipient's key and
// the decryption part to record.
func restoreEnvelopeRecord(record map[string]any, part *artifacts.ShareRestorePart) error {
	_, recipientPub, err := demoNewcomer()
	if err != nil {
		return err
	}

	h := part.Part.Header

	record[keyEnvelopeDomain] = string(canonical.DomainRestorePartEnvelope)
	record[keyHeader] = map[string]any{
		keyAccountID:           h.AccountID.String(),
		keyAccountManifestHash: h.AccountManifestHash,
		keyAttemptID:           h.AttemptID.String(),
		keyCreatedAtUnixMs:     h.CreatedAtUnixMs,
		keyExpiresAtUnixMs:     h.ExpiresAtUnixMs,
		keyKeyEpoch:            h.KeyEpoch,
		keyMessageID:           h.MessageID.String(),
		keyProtocolVersion:     uint64(h.ProtocolVersion),
		keyRecipientSignerID:   h.RecipientSignerID.String(),
		keyRound:               h.Round,
		keySenderSignerID:      h.SenderSignerID.String(),
		keySequence:            h.Sequence,
		keySuite:               string(h.Suite),
		keyVersion:             h.Version,
	}
	record[keyHeaderCanonicalHex] = hex.EncodeToString(h.Canonical())
	record[keyEncapsulationHex] = sampleRestoreEncapsulationHex
	record[keyCiphertextHex] = sampleRestoreCiphertextHex
	record[keySenderSignatureHex] = sampleRestoreSenderSignatureHex
	record[keyRestoreEnvelopeNote] = noteRestoreEnvelope
	record[keyPartialHex] = hex.EncodeToString(demoRestorePartial())
	record[keyRecipientSeedHex] = seededHex(demoNewcomerSeed)
	record[keyRecipientEncPubHex] = hex.EncodeToString(recipientPub)

	return nil
}

// buildShareRestorePartVector produces share_restore_part.json: the
// owner's sealed part and its refusal of the demo restore.
func buildShareRestorePartVector() ([]byte, error) {
	binding, err := demoRestoreBindingValues()
	if err != nil {
		return nil, err
	}

	sealed, err := demoSealedRestorePart(binding)
	if err != nil {
		return nil, err
	}

	err = checkRestoreSample(sealed)
	if err != nil {
		return nil, err
	}

	refusalFields := demoRestorePartFields(binding)
	refusalFields.Refusal = artifacts.RestoreRefusalCopyUnknown

	_, ownerPriv := seededIdentity(demoOwnerSeed)

	refused, err := artifacts.NewShareRestoreRefusal(ownerPriv, refusalFields)
	if err != nil {
		return nil, fmt.Errorf("demo restore refusal: %w", err)
	}

	sealedRecord := restorePartRecord(sealed)

	err = restoreEnvelopeRecord(sealedRecord, sealed)
	if err != nil {
		return nil, err
	}

	file := map[string]any{
		keyNote:             noteShareRestorePart,
		keyRefusedPart:      restorePartRecord(refused),
		keyRestoreVaultHash: binding.vaultHash,
		keySealedPart:       sealedRecord,
		keyWarning:          warningTestSeed,
	}

	return marshalVector(file)
}

// checkRestoreSample opens the recorded envelope with the newcomer's
// recorded seed, so a stale sample fails generation rather than the test.
func checkRestoreSample(part *artifacts.ShareRestorePart) error {
	ownerPub, _ := seededIdentity(demoOwnerSeed)

	_, recipientPriv, err := envelope.GenerateEncryptionKey(
		bytes.NewReader(bytes.Repeat([]byte{demoNewcomerSeed}, demoEncryptionSeedBytes)))
	if err != nil {
		return fmt.Errorf("newcomer encryption key: %w", err)
	}

	partial, err := part.Open(ownerPub, recipientPriv)
	if err != nil {
		return fmt.Errorf("opening the demo restore part: %w", err)
	}

	if !bytes.Equal(partial, demoRestorePartial()) {
		return errRestoreSampleDiverges
	}

	return nil
}

// restoreAttestationRecord is the JSON record of one restore attestation.
func restoreAttestationRecord(att *artifacts.ShareRestoreAttestation) map[string]any {
	newcomerPub, _ := seededIdentity(demoNewcomerSeed)

	return map[string]any{
		keyAccountID:            att.AccountID.String(),
		keyAccountManifestHash:  att.AccountManifestHash,
		keyAttemptID:            att.AttemptID.String(),
		keyBackupHash:           att.BackupHash,
		keyCanonicalHex:         hex.EncodeToString(att.Canonical()),
		keyCreatedAtUnixMs:      att.CreatedAtUnixMs,
		keyDomain:               string(canonical.DomainShareRestoreAttestation),
		keyIdentityPublicKeyHex: hex.EncodeToString(newcomerPub),
		keyIdentitySignatureHex: hex.EncodeToString(att.IdentitySignature),
		keyKeyEpoch:             att.KeyEpoch,
		keyOwnPublicShareHex:    hex.EncodeToString(att.OwnPublicShare),
		keyRefusal:              string(att.Refusal),
		keySeat:                 att.Seat,
		keySeedHex:              seededHex(demoNewcomerSeed),
		keySignerID:             att.SignerID.String(),
		keyVaultID:              att.VaultID.String(),
		keyVersion:              att.Version,
	}
}

// buildShareRestoreAttestationVector produces
// share_restore_attestation.json: the newcomer's restored and refused
// statements about the demo restore.
func buildShareRestoreAttestationVector() ([]byte, error) {
	binding, err := demoRestoreBindingValues()
	if err != nil {
		return nil, err
	}

	_, newcomerPriv := seededIdentity(demoNewcomerSeed)

	fields := artifacts.ShareRestoreAttestation{
		Version:             artifacts.ShareRestoreAttestationVersion,
		VaultID:             mustParseUUID(demoVaultIDString),
		AccountID:           mustParseUUID(demoAccountIDString),
		AccountManifestHash: binding.manifestHash,
		KeyEpoch:            demoRestoreKeyEpoch,
		Seat:                demoSeat(demoRestoreSeatNumber),
		AttemptID:           mustParseUUID(demoRestoreAttemptID),
		BackupHash:          binding.backupHash,
		SignerID:            mustParseUUID(demoNewcomerIDString),
		Refusal:             "",
		OwnPublicShare:      demoPublicShare(demoRestoredShareScalar),
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
		IdentitySignature:   nil,
	}

	restored, err := artifacts.NewShareRestoreAttestation(newcomerPriv, fields)
	if err != nil {
		return nil, fmt.Errorf("demo restore attestation: %w", err)
	}

	fields.Refusal = artifacts.RestoreAttestationBackupInvalid
	fields.OwnPublicShare = nil

	refused, err := artifacts.NewShareRestoreAttestation(newcomerPriv, fields)
	if err != nil {
		return nil, fmt.Errorf("demo restore refusal attestation: %w", err)
	}

	file := map[string]any{
		keyNote:     noteShareRestoreAttestation,
		keyRefused:  restoreAttestationRecord(refused),
		keyRestored: restoreAttestationRecord(restored),
		keyWarning:  warningTestSeed,
	}

	return marshalVector(file)
}
