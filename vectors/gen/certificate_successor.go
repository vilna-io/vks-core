package main

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"
)

// demoTransferAttemptIDString is the attempt every key attestation of a demo
// successor certificate shares.
const demoTransferAttemptIDString = "019d0000-0000-7000-8000-0000000000b8"

// successorKeyEpoch is the key epoch of every demo successor certificate.
const successorKeyEpoch = 1

// Keys of certificate_v2_successor.json.
const (
	keySuccessor               = "successor"
	keySuccessorOverLayout1    = "successor_over_layout1_root"
	keyPredecessorHash         = "predecessor_certificate_hash"
	keyPredecessorContainerHex = "predecessor_container_hex"
)

const noteCertificateV2Successor = "Two layout-2 certificates that carry the demo account's key to a later " +
	"vault version, each with the certificate it continues. successor continues the certificate of " +
	"certificate_v2.json: its lineage is that certificate's version and the replacement that hands seat 2 " +
	"to the newcomer. successor_over_layout1_root continues the layout-1 certificate of certificate_file.json: " +
	"its lineage starts at the layout-1 vault, which carries no acceptances, and a replacement keeps the " +
	"derived urn:vks:signer: seats and hands the limits signer's seat to the newcomer. In both, the kept " +
	"holders' shares are carried, the newcomer's is restored and every key attestation names the " +
	"predecessor as its base. Each record carries both certificate files; the artifacts test decodes " +
	"them, re-encodes them byte for byte and runs Verify and VerifySuccessor."

// buildCertificateV2SuccessorVector produces certificate_v2_successor.json.
func buildCertificateV2SuccessorVector() ([]byte, error) {
	layout2Prev, err := demoCertificateV2()
	if err != nil {
		return nil, err
	}

	replacement, err := demoRestoreVersion()
	if err != nil {
		return nil, err
	}

	layout2Next, err := demoSuccessorCertificate(layout2Prev, []artifacts.VaultManifest{demoVaultV2(), replacement})
	if err != nil {
		return nil, err
	}

	layout1Prev, err := demoCertificate()
	if err != nil {
		return nil, err
	}

	layout1Replacement, err := demoLayout1Replacement()
	if err != nil {
		return nil, err
	}

	layout1Next, err := demoSuccessorCertificate(layout1Prev,
		[]artifacts.VaultManifest{demoVault(), layout1Replacement})
	if err != nil {
		return nil, err
	}

	file := map[string]any{
		keySuccessor:            successorRecord(layout2Prev, layout2Next),
		keySuccessorOverLayout1: successorRecord(layout1Prev, layout1Next),
		keyNote:                 noteCertificateV2Successor,
	}

	return marshalVector(file)
}

// successorRecord is one record of certificate_v2_successor.json: both
// certificate files and the successor's identifying values.
func successorRecord(prev, next *artifacts.AccountCertificate) map[string]any {
	lineage := make([]string, 0, len(next.Lineage))
	for _, entry := range next.Lineage {
		lineage = append(lineage, entry.Manifest.Hash())
	}

	holdings := make([]map[string]any, 0, len(next.KeyAttestations))
	for _, attestation := range next.KeyAttestations {
		holdings = append(holdings, map[string]any{
			keyOrigin:            string(attestation.Origin),
			keyOwnPublicShareHex: hex.EncodeToString(attestation.OwnPublicShare),
			keySeat:              attestation.Seat,
			keySignerID:          attestation.SignerID.String(),
		})
	}

	return map[string]any{
		keyCanonicalHex:            hex.EncodeToString(next.Canonical()),
		keyCertificateHash:         next.Hash(),
		keyContainerHex:            hex.EncodeToString(next.EncodeFile()),
		keyKeyAttestations:         holdings,
		keyKeyEpoch:                next.KeyEpoch,
		keyLineageVaultHashes:      lineage,
		keyPredecessorContainerHex: hex.EncodeToString(prev.EncodeFile()),
		keyPredecessorHash:         prev.Hash(),
		keyPreviousCertificateHash: next.PreviousCertificateHash,
		keyVersion:                 next.Version,
	}
}

// demoLayout1Replacement is the layout-1 demo vault one version deeper, in
// layout 2: the derived seats are kept, and the limits signer's seat goes to
// the newcomer, its window opening 1 ms after the root's and lasting one day.
func demoLayout1Replacement() (artifacts.VaultManifest, error) {
	root := demoVault()

	newcomer, _, err := demoNewcomer()
	if err != nil {
		return artifacts.VaultManifest{}, err
	}

	owner, limits, manager := root.Participants[0], root.Participants[1], root.Participants[2]
	owner.Seat = artifacts.PartyName(owner.SignerID)
	manager.Seat = artifacts.PartyName(manager.SignerID)
	newcomer.Seat = artifacts.PartyName(limits.SignerID)

	createdAt := root.CreatedAtUnixMs + 1

	version := artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion2,
		VaultID:           root.VaultID,
		Sequence:          1,
		PreviousVaultHash: root.Hash(),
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
		return artifacts.VaultManifest{}, fmt.Errorf("demo layout-1 replacement: %w", err)
	}

	return version, nil
}

// demoSuccessorPrivateKeys are the demo signers' identity keys and the
// newcomer's.
func demoSuccessorPrivateKeys() map[uuid.UUID]identity.PrivateKey {
	privs := demoPrivateKeys()
	_, newcomer := seededIdentity(demoNewcomerSeed)
	privs[mustParseUUID(demoNewcomerIDString)] = newcomer

	return privs
}

// demoSuccessorCertificate is the complete, signed layout-2 certificate that
// continues prev's key over versions, the lineage from the vault's first
// version: the same key and address at key epoch 1, one key attestation per
// holder of the last version, carried where the seat's holder is prev's and
// restored otherwise, each seat keeping the own public share it had in the
// demo key generation.
func demoSuccessorCertificate(
	prev *artifacts.AccountCertificate, versions []artifacts.VaultManifest,
) (*artifacts.AccountCertificate, error) {
	privs := demoSuccessorPrivateKeys()

	lineage, err := demoLineage(versions, privs)
	if err != nil {
		return nil, err
	}

	vault := versions[len(versions)-1]

	account := demoAccountManifest()
	account.VaultHash = vault.Hash()
	account.KeyEpoch = successorKeyEpoch

	cert := &artifacts.AccountCertificate{
		Version:                 artifacts.AccountCertificateVersion2,
		AccountID:               mustParseUUID(demoAccountIDString),
		VaultManifest:           vault,
		VaultHash:               vault.Hash(),
		AccountManifest:         account,
		AccountManifestHash:     account.Hash(),
		KeyEpoch:                account.KeyEpoch,
		DKGAttemptID:            mustParseUUID(demoTransferAttemptIDString),
		PublicKey:               mustHex(dkgPublicKeyHex),
		Address:                 demoAddress,
		DKGAttestations:         nil,
		ActivationTests:         nil,
		Acceptances:             nil,
		CreatedAtUnixMs:         demoCreatedAtUnixMs,
		KeyAttestations:         nil,
		PreviousCertificateHash: prev.Hash(),
		Lineage:                 lineage,
	}

	err = appendSuccessorKeyAttestations(cert, prev, privs)
	if err != nil {
		return nil, err
	}

	quorums, err := vault.AccessRule.MinimalQuorums()
	if err != nil {
		return nil, fmt.Errorf("demo access rule: %w", err)
	}

	for index, quorum := range quorums {
		err = appendActivationTest(cert, privs, index, quorum)
		if err != nil {
			return nil, err
		}
	}

	err = appendAcceptances(cert, privs)
	if err != nil {
		return nil, err
	}

	return cert, nil
}

// demoLineage is versions as a lineage: a layout-1 version with no
// acceptances, every layout-2 version accepted by all its holders.
func demoLineage(
	versions []artifacts.VaultManifest, privs map[uuid.UUID]identity.PrivateKey,
) ([]artifacts.LineageEntry, error) {
	lineage := make([]artifacts.LineageEntry, 0, len(versions))

	for _, version := range versions {
		if version.Version == artifacts.VaultManifestVersion1 {
			lineage = append(lineage, artifacts.LineageEntry{Manifest: version, Acceptances: nil})

			continue
		}

		entry, err := acceptedLineageEntry(version, privs)
		if err != nil {
			return nil, err
		}

		lineage = append(lineage, entry)
	}

	return lineage, nil
}

// appendSuccessorKeyAttestations signs one key attestation per holder of
// cert's vault version, on its seat, naming prev as its base.
func appendSuccessorKeyAttestations(
	cert, prev *artifacts.AccountCertificate, privs map[uuid.UUID]identity.PrivateKey,
) error {
	for _, holder := range cert.VaultManifest.Participants {
		seat, _ := cert.VaultManifest.SeatOf(holder.SignerID)

		share, err := demoSeatShare(prev, seat)
		if err != nil {
			return err
		}

		origin := artifacts.KeyOriginRestored
		if held, ok := prev.VaultManifest.HolderOf(seat); ok && held.SignerID == holder.SignerID {
			origin = artifacts.KeyOriginCarried
		}

		attestation, err := artifacts.NewKeyAttestation(privs[holder.SignerID], artifacts.KeyAttestation{
			Version:             artifacts.KeyAttestationVersion,
			AccountID:           cert.AccountID,
			AccountManifestHash: cert.AccountManifestHash,
			KeyEpoch:            cert.KeyEpoch,
			AttemptID:           cert.DKGAttemptID,
			PublicKey:           mustHex(dkgPublicKeyHex),
			Address:             cert.Address,
			SignerID:            holder.SignerID,
			Seat:                seat,
			OwnPublicShare:      share,
			Origin:              origin,
			BaseCertificateHash: prev.Hash(),
			IdentityPublicKey:   nil,
			CreatedAtUnixMs:     demoCreatedAtUnixMs,
			IdentitySignature:   nil,
		})
		if err != nil {
			return fmt.Errorf("signing demo successor key attestation: %w", err)
		}

		cert.KeyAttestations = append(cert.KeyAttestations, attestation)
	}

	return nil
}

// demoSeatShare is the own public share of seat in the demo key generation:
// the one prev records for it in layout 2, and in layout 1, which records
// none, the share the layout-2 demo gives the participant at the same
// position, (index+2)·G.
func demoSeatShare(prev *artifacts.AccountCertificate, seat string) ([]byte, error) {
	const firstShareScalar = 2

	for _, attestation := range prev.KeyAttestations {
		if attestation.Seat == seat {
			return attestation.OwnPublicShare, nil
		}
	}

	for i, participant := range prev.VaultManifest.Participants {
		if artifacts.PartyName(participant.SignerID) == seat {
			return demoPublicShare(byte(firstShareScalar + i)), nil
		}
	}

	return nil, fmt.Errorf("%w: seat %q", errNoDemoShare, seat)
}

// errNoDemoShare means a demo seat has no own public share, a generator
// defect.
var errNoDemoShare = errors.New("vector fixture: no demo own public share for the seat")
