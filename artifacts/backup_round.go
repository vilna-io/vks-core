package artifacts

import (
	"fmt"
	"slices"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/identity"
)

// AttributedBackupAttestation is a backup attestation together with the
// identity public key that is said to have signed it. ConfirmBackupRound
// trusts neither: it matches the key against the holder's recorded
// fingerprint before the signature counts.
type AttributedBackupAttestation struct {
	Attestation       *BackupAttestation
	IdentityPublicKey identity.PublicKey
}

// backupRound is the round every attestation and copy is checked against.
type backupRound struct {
	version    VaultManifest
	vaultHash  string
	accountID  uuid.UUID
	roundID    uuid.UUID
	keySetHash string
}

// ConfirmBackupRound reports whether every holder of version confirmed the
// round: the condition under which the round's copies count as held by all
// holders, which is what decides whether they may be retained and relied on
// to restore a seat. It holds when version passes Validate and attestations
// carry exactly one attestation per participant of version (by SignerID,
// none from anyone else), where each attestation:
//
//   - is not nil;
//   - comes with an identity public key that is well formed and has the
//     fingerprint version records for its signer, checked before the
//     signature is relied on (a well-formed key with another fingerprint
//     is ErrSignatureInvalid);
//   - verifies under that key (BackupAttestation.Verify);
//   - names version's VaultID and Hash, accountID, roundID and keySetHash;
//   - lists only seats version contains;
//   - lists exactly the same copies, seat for seat and hash for hash, as
//     every other attestation.
//
// It returns that common list of copies, as a copy the caller owns. The
// order of attestations does not matter.
//
// Errors wrap ErrInvalid, ErrUnsupported for a version or attestation
// layout this package does not know, and ErrSignatureInvalid for a key that
// is not the holder's or a signature that does not verify. The function
// reads no clock: whether the round is still current is the caller's
// question.
func ConfirmBackupRound(version VaultManifest, accountID, roundID uuid.UUID, keySetHash string,
	attestations []AttributedBackupAttestation,
) ([]BackupRef, error) {
	err := version.Validate()
	if err != nil {
		return nil, err
	}

	round := backupRound{
		version: version, vaultHash: version.Hash(), accountID: accountID, roundID: roundID, keySetHash: keySetHash,
	}
	seen := make(map[uuid.UUID]struct{}, len(version.Participants))

	var common []BackupRef

	for _, attributed := range attestations {
		att, attErr := round.confirmAttestation(attributed, seen)
		if attErr != nil {
			return nil, attErr
		}

		if common == nil {
			common = att.Backups
		} else if !slices.Equal(common, att.Backups) {
			return nil, fmt.Errorf("%w: holder %s attests other copies than another holder of the round",
				ErrInvalid, att.SignerID)
		}
	}

	if len(seen) != len(version.Participants) {
		return nil, fmt.Errorf("%w: %d of %d holders confirmed the backup round",
			ErrInvalid, len(seen), len(version.Participants))
	}

	return slices.Clone(common), nil
}

// confirmAttestation authenticates one attestation against the round's
// version, checks that it names the round and lists only the version's
// seats, and records its signer in seen. It refuses a signer already in
// seen.
func (r backupRound) confirmAttestation(
	attributed AttributedBackupAttestation, seen map[uuid.UUID]struct{},
) (*BackupAttestation, error) {
	att := attributed.Attestation
	if att == nil {
		return nil, fmt.Errorf("%w: a backup attestation is missing", ErrInvalid)
	}

	participant, ok := participantByID(r.version, att.SignerID)
	if !ok {
		return nil, fmt.Errorf("%w: signer %s is not a holder of the vault version", ErrInvalid, att.SignerID)
	}

	if _, repeated := seen[att.SignerID]; repeated {
		return nil, fmt.Errorf("%w: holder %s attests the round more than once", ErrInvalid, att.SignerID)
	}

	err := checkHolderIdentityKey(participant, attributed.IdentityPublicKey)
	if err != nil {
		return nil, err
	}

	err = att.Verify(attributed.IdentityPublicKey)
	if err != nil {
		return nil, err
	}

	err = r.checkNamed(att.VaultID, att.VaultHash, att.RoundID, att.KeySetHash)
	if err != nil {
		return nil, fmt.Errorf("holder %s's attestation: %w", att.SignerID, err)
	}

	if att.AccountID != r.accountID {
		return nil, fmt.Errorf("%w: holder %s attests a round of another account", ErrInvalid, att.SignerID)
	}

	for _, ref := range att.Backups {
		if _, held := r.version.HolderOf(ref.Seat); !held {
			return nil, fmt.Errorf("%w: holder %s attests a copy for seat %q, which the vault version lacks",
				ErrInvalid, att.SignerID, ref.Seat)
		}
	}

	seen[att.SignerID] = struct{}{}

	return att, nil
}

// checkNamed refuses a vault id, vault hash, round id or key set hash that
// is not the round's.
func (r backupRound) checkNamed(vaultID uuid.UUID, vaultHash string, roundID uuid.UUID, keySetHash string) error {
	switch {
	case vaultID != r.version.VaultID:
		return fmt.Errorf("%w: it names another vault", ErrInvalid)
	case vaultHash != r.vaultHash:
		return fmt.Errorf("%w: it names another vault version", ErrInvalid)
	case roundID != r.roundID:
		return fmt.Errorf("%w: it names another backup round", ErrInvalid)
	case keySetHash != r.keySetHash:
		return fmt.Errorf("%w: it names another recovery key set", ErrInvalid)
	}

	return nil
}

// checkHolderIdentityKey refuses pub unless it is a well-formed identity
// key (ErrInvalid otherwise) whose fingerprint is the one the version
// records for participant. A well-formed key that is not the holder's makes
// whatever it verifies not the holder's signature, so that refusal wraps
// ErrSignatureInvalid.
func checkHolderIdentityKey(participant Participant, pub identity.PublicKey) error {
	err := pub.Valid()
	if err != nil {
		return fmt.Errorf("%w: holder %s identity public key: %w", ErrInvalid, participant.SignerID, err)
	}

	if pub.Fingerprint() != participant.IdentityKeyFingerprint {
		return fmt.Errorf("%w: the identity public key is not the one the vault version records for holder %s",
			ErrSignatureInvalid, participant.SignerID)
	}

	return nil
}

// CheckBackupForRound checks one received copy against its round. It
// passes when b is not nil, version passes Validate, and:
//
//   - version.HolderOf(b.Seat) is b.SignerID;
//   - pub is a well-formed identity key with the fingerprint version
//     records for b.SignerID, checked before the signature is relied on (a
//     well-formed key with another fingerprint is ErrSignatureInvalid), and
//     b verifies under it (ShareBackup.Verify);
//   - b.VaultID, b.VaultHash, b.RoundID and b.KeySetHash equal
//     version.VaultID, version.Hash(), roundID and keySetHash;
//   - cert is not nil, names b.AccountID, and cert.VaultManifest.HolderOf
//     (b.Seat) is b.SignerID, so the copy comes from the holder the account's
//     key was certified to on that seat.
//
// It does not choose or verify cert: which certificate is current for the
// account, its verification and its place in the account's chain are the
// caller's, and the answer means something only for a certificate the
// caller verified. It reads no clock.
//
// Errors wrap ErrInvalid, ErrUnsupported for a layout this package does not
// know, and ErrSignatureInvalid for a key that is not the holder's or a
// signature that does not verify.
func CheckBackupForRound(b *ShareBackup, pub identity.PublicKey, version VaultManifest,
	cert *AccountCertificate, roundID uuid.UUID, keySetHash string,
) error {
	if b == nil {
		return fmt.Errorf("%w: no share backup", ErrInvalid)
	}

	err := version.Validate()
	if err != nil {
		return err
	}

	holder, ok := version.HolderOf(b.Seat)
	if !ok || holder.SignerID != b.SignerID {
		return fmt.Errorf("%w: signer %s does not hold seat %q in the vault version", ErrInvalid, b.SignerID, b.Seat)
	}

	err = checkHolderIdentityKey(holder, pub)
	if err != nil {
		return err
	}

	err = b.Verify(pub)
	if err != nil {
		return err
	}

	round := backupRound{
		version: version, vaultHash: version.Hash(), accountID: uuid.Nil, roundID: roundID, keySetHash: keySetHash,
	}

	err = round.checkNamed(b.VaultID, b.VaultHash, b.RoundID, b.KeySetHash)
	if err != nil {
		return fmt.Errorf("share backup of seat %q: %w", b.Seat, err)
	}

	return checkBackupCertificate(b, cert)
}

// checkBackupCertificate refuses a nil cert, a cert of another account and
// a cert whose vault version does not give b's seat to b's signer.
func checkBackupCertificate(b *ShareBackup, cert *AccountCertificate) error {
	if cert == nil {
		return fmt.Errorf("%w: no account certificate", ErrInvalid)
	}

	if cert.AccountID != b.AccountID {
		return fmt.Errorf("%w: the account certificate is for another account", ErrInvalid)
	}

	holder, ok := cert.VaultManifest.HolderOf(b.Seat)
	if !ok || holder.SignerID != b.SignerID {
		return fmt.Errorf("%w: the account certificate does not name signer %s on seat %q",
			ErrInvalid, b.SignerID, b.Seat)
	}

	return nil
}
