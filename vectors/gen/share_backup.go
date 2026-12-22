package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
)

// JSON keys only share_backup.json and backup_attestation.json carry.
const (
	keyShareBackup       = "share_backup"
	keyBackupAttestation = "backup_attestation"
	keyHashDomain        = "hash_domain"
	keyLabelDomain       = "label_domain"
	keyLabel             = "label"
	keyLabelInputHex     = "label_input_hex"
	keyKeySetHash        = "key_set_hash"
	keyRoundID           = "round_id"
	keyPublicShareHex    = "public_share_hex"
	keyBackups           = "backups"
	keyBackupHash        = "backup_hash"
)

// errLabelInputDiverges reports that the label input written to the vector
// does not hash to the label BackupLabel computes.
var errLabelInputDiverges = errors.New("share backup label input does not hash to the label")

// demoRoundIDString is the id of the demo backup round, matching the
// artifacts tests' fixture.
const demoRoundIDString = "019d0000-0000-7000-8000-0000000000e1"

// Lengths of the demo backup's opaque parts: the vectors show the encoding,
// not a real encrypted share.
const (
	demoBackupPublicShareBytes = 32
	demoBackupCiphertextBytes  = 64
)

// The limits signer's demo seat number and the scalar behind its demo
// public share, matching the artifacts tests' fixture.
const (
	demoLimitsSeatNumber  = 2
	demoLimitsShareScalar = 3
)

const noteShareBackup = "The demo owner's backup of its share of the demo account on seat 1, made in the " +
	"demo round for the vault version of vault_manifest_v2.json and the recovery key set of " +
	"recovery_key.json. The public share and the ciphertext are opaque test bytes. The artifacts test " +
	"rebuilds the backup from these fields and verifies its exact bytes, signature, hash and label. " +
	"label_input_hex is the canonical encoding of vault_id, account_id, seat, vault_hash and key_set_hash, " +
	"in that order, which label hashes under label_domain."

const noteBackupAttestation = "The demo owner's attestation of the demo round: the owner's copy on seat 1 " +
	"(the backup of share_backup.json) and the limits signer's copy on seat 2, ascending by seat. The " +
	"artifacts test rebuilds the attestation from these fields and verifies its exact bytes and signature."

// demoBackupPublicShare is the opaque share public part of signer's demo
// backup, matching the artifacts tests' fixture.
func demoBackupPublicShare(signer uuid.UUID) []byte {
	return append([]byte{0xb5}, bytes.Repeat([]byte{signer[15]}, demoBackupPublicShareBytes-1)...)
}

// demoBackupCiphertext is the opaque ciphertext of signer's demo backup,
// matching the artifacts tests' fixture.
func demoBackupCiphertext(signer uuid.UUID) []byte {
	return append([]byte{0xbc}, bytes.Repeat([]byte{signer[15]}, demoBackupCiphertextBytes-1)...)
}

// demoKeySetHash is the hash of the recovery key set recovery_key.json
// records.
func demoKeySetHash() (string, error) {
	keys, err := demoRecoveryKeys()
	if err != nil {
		return "", err
	}

	set, err := artifacts.NewRecoveryKeySet(demoVaultV2(), keys)
	if err != nil {
		return "", fmt.Errorf("demo recovery key set: %w", err)
	}

	return set.Hash(), nil
}

// demoShareBackup is signer's signed demo backup on seat, whose own public
// share is scalar·G.
func demoShareBackup(signer uuid.UUID, seat string, scalar byte) (*artifacts.ShareBackup, error) {
	keySetHash, err := demoKeySetHash()
	if err != nil {
		return nil, err
	}

	_, priv := seededIdentity(demoSeedsBySigner()[signer])

	backup, err := artifacts.NewShareBackup(priv, artifacts.ShareBackup{
		Version:           artifacts.ShareBackupVersion,
		VaultID:           mustParseUUID(demoVaultIDString),
		AccountID:         mustParseUUID(demoAccountIDString),
		Seat:              seat,
		SignerID:          signer,
		VaultHash:         demoVaultV2().Hash(),
		KeySetHash:        keySetHash,
		RoundID:           mustParseUUID(demoRoundIDString),
		OwnPublicShare:    demoPublicShare(scalar),
		PublicShare:       demoBackupPublicShare(signer),
		Ciphertext:        demoBackupCiphertext(signer),
		CreatedAtUnixMs:   demoCreatedAtUnixMs,
		IdentitySignature: nil,
	})
	if err != nil {
		return nil, fmt.Errorf("demo share backup of %s: %w", signer, err)
	}

	return backup, nil
}

// buildShareBackupVector produces share_backup.json: the owner's backup on
// seat 1 in the demo round.
func buildShareBackupVector() ([]byte, error) {
	backup, err := demoShareBackup(mustParseUUID(demoOwnerIDString), demoSeat(1), demoOwnerShareScalar)
	if err != nil {
		return nil, err
	}

	label, err := backup.Label()
	if err != nil {
		return nil, fmt.Errorf("demo share backup label: %w", err)
	}

	ownerPub, _ := seededIdentity(demoOwnerSeed)

	// The bytes the label hashes: the backup's five context values in
	// BackupLabel's order, so another implementation can check its encoding
	// before its hash.
	labelInput := canonical.New().
		Bytes(backup.VaultID[:]).
		Bytes(backup.AccountID[:]).
		String(backup.Seat).
		String(backup.VaultHash).
		String(backup.KeySetHash).
		Finish()
	if canonical.HashString(canonical.DomainShareBackupLabel, labelInput) != label {
		return nil, errLabelInputDiverges
	}

	file := map[string]any{
		keyNote: noteShareBackup,
		keyShareBackup: map[string]any{
			keyAccountID:            backup.AccountID.String(),
			keyCanonicalHex:         hex.EncodeToString(backup.Canonical()),
			keyCiphertextHex:        hex.EncodeToString(backup.Ciphertext),
			keyCreatedAtUnixMs:      backup.CreatedAtUnixMs,
			keyDomain:               string(canonical.DomainShareBackup),
			keyHash:                 backup.Hash(),
			keyHashDomain:           string(canonical.DomainShareBackupHash),
			keyIdentityPublicKeyHex: hex.EncodeToString(ownerPub),
			keyIdentitySignatureHex: hex.EncodeToString(backup.IdentitySignature),
			keyKeySetHash:           backup.KeySetHash,
			keyLabel:                label,
			keyLabelDomain:          string(canonical.DomainShareBackupLabel),
			keyLabelInputHex:        hex.EncodeToString(labelInput),
			keyOwnPublicShareHex:    hex.EncodeToString(backup.OwnPublicShare),
			keyPublicShareHex:       hex.EncodeToString(backup.PublicShare),
			keyRoundID:              backup.RoundID.String(),
			keySeat:                 backup.Seat,
			keySeedHex:              seededHex(demoOwnerSeed),
			keySignerID:             backup.SignerID.String(),
			keyVaultHash:            backup.VaultHash,
			keyVaultID:              backup.VaultID.String(),
			keyVersion:              backup.Version,
		},
		keyWarning: warningTestSeed,
	}

	return marshalVector(file)
}

// demoRoundBackups are the two copies of the demo round: the owner's on
// seat 1 and the limits signer's on seat 2.
func demoRoundBackups() ([]artifacts.BackupRef, error) {
	owner, err := demoShareBackup(mustParseUUID(demoOwnerIDString), demoSeat(1), demoOwnerShareScalar)
	if err != nil {
		return nil, err
	}

	limits, err := demoShareBackup(
		mustParseUUID(demoLimitsIDString),
		demoSeat(demoLimitsSeatNumber),
		demoLimitsShareScalar,
	)
	if err != nil {
		return nil, err
	}

	return []artifacts.BackupRef{
		{Seat: owner.Seat, BackupHash: owner.Hash()},
		{Seat: limits.Seat, BackupHash: limits.Hash()},
	}, nil
}

// buildBackupAttestationVector produces backup_attestation.json: the
// owner's attestation of the demo round's two copies.
func buildBackupAttestationVector() ([]byte, error) {
	backups, err := demoRoundBackups()
	if err != nil {
		return nil, err
	}

	keySetHash, err := demoKeySetHash()
	if err != nil {
		return nil, err
	}

	ownerPub, ownerPriv := seededIdentity(demoOwnerSeed)

	att, err := artifacts.NewBackupAttestation(ownerPriv, artifacts.BackupAttestation{
		Version:           artifacts.BackupAttestationVersion,
		VaultID:           mustParseUUID(demoVaultIDString),
		AccountID:         mustParseUUID(demoAccountIDString),
		VaultHash:         demoVaultV2().Hash(),
		KeySetHash:        keySetHash,
		RoundID:           mustParseUUID(demoRoundIDString),
		SignerID:          mustParseUUID(demoOwnerIDString),
		Backups:           backups,
		CreatedAtUnixMs:   demoCreatedAtUnixMs,
		IdentitySignature: nil,
	})
	if err != nil {
		return nil, fmt.Errorf("demo backup attestation: %w", err)
	}

	refs := make([]map[string]any, 0, len(att.Backups))
	for _, ref := range att.Backups {
		refs = append(refs, map[string]any{keyBackupHash: ref.BackupHash, keySeat: ref.Seat})
	}

	file := map[string]any{
		keyBackupAttestation: map[string]any{
			keyAccountID:            att.AccountID.String(),
			keyBackups:              refs,
			keyCanonicalHex:         hex.EncodeToString(att.Canonical()),
			keyCreatedAtUnixMs:      att.CreatedAtUnixMs,
			keyDomain:               string(canonical.DomainBackupAttestation),
			keyIdentityPublicKeyHex: hex.EncodeToString(ownerPub),
			keyIdentitySignatureHex: hex.EncodeToString(att.IdentitySignature),
			keyKeySetHash:           att.KeySetHash,
			keyRoundID:              att.RoundID.String(),
			keySeedHex:              seededHex(demoOwnerSeed),
			keySignerID:             att.SignerID.String(),
			keyVaultHash:            att.VaultHash,
			keyVaultID:              att.VaultID.String(),
			keyVersion:              att.Version,
		},
		keyNote:    noteBackupAttestation,
		keyWarning: warningTestSeed,
	}

	return marshalVector(file)
}
