package main

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/support"
)

// Literals only this group of files needs: the pairing nonces, the
// enrollment challenge, the stand-in encryption key's layout, and the audit
// chain's event spacing.
const (
	demoSignerHelloHubNonce = "nonce-0123456789abcdef"
	demoHubHelloNonce       = "nonce-fedcba9876543210"

	demoEnrollmentChallenge = "challenge-0123456789abcdef"

	encryptionKeyFirstByte = 0x40
	encryptionKeySize      = 32

	auditEventStepMs int64 = 1_000

	// The ceremony link's position in the chain: sequence 2, third event.
	auditEventCeremonySequence = 2
)

// The two ways the demo certificate can be missing an owner record. They
// are sentinels rather than inline errors because a demoCertificate() that
// hits either is a generator defect, not a data condition.
var (
	errOwnerAttestedNothing = errors.New(
		"demo certificate: the owner attested no record of the first activation test")
	errOwnerAcceptedNothing = errors.New("demo certificate: the owner accepted nothing")
)

// errDemoHelloRefused means the demo policy refuses the demo signer release,
// a generator defect: the hub hello vector needs an admitted status.
var errDemoHelloRefused = errors.New("hello: the demo policy refuses the demo signer release")

// buildVaultManifestVector produces vault_manifest.json: the demo vault's
// recorded fields plus its canonical bytes and domain-separated hash.
func buildVaultManifestVector() ([]byte, error) {
	vault := demoVault()

	participants := make([]map[string]any, 0, len(vault.Participants))
	for _, participant := range vault.Participants {
		participants = append(participants, map[string]any{
			keyEncryptionKeyFingerprint: string(participant.EncryptionKeyFingerprint),
			keyIdentityKeyFingerprint:   string(participant.IdentityKeyFingerprint),
			keySignerID:                 participant.SignerID.String(),
		})
	}

	file := map[string]any{
		keyCanonicalHex: hex.EncodeToString(vault.Canonical()),
		keyManifest: map[string]any{
			keyAccessRule: map[string]any{
				keyOptional:  uuidStrings(vault.AccessRule.Optional),
				keyRequired:  uuidStrings(vault.AccessRule.Required),
				keyThreshold: vault.AccessRule.Threshold,
			},
			keyCreatedAtUnixMs: vault.CreatedAtUnixMs,
			keyExpiresAtUnixMs: vault.ExpiresAtUnixMs,
			keyParticipants:    participants,
			keyVaultID:         vault.VaultID.String(),
			keyVersion:         vault.Version,
		},
		keyNote:      noteVaultManifest,
		keyVaultHash: vault.Hash(),
	}

	return marshalVector(file)
}

// buildVaultManifestV2Vector produces vault_manifest_v2.json: the layout-2
// demo vault's recorded fields plus its canonical bytes and hash.
func buildVaultManifestV2Vector() ([]byte, error) {
	vault := demoVaultV2()

	participants := make([]map[string]any, 0, len(vault.Participants))
	for _, participant := range vault.Participants {
		participants = append(participants, map[string]any{
			keyEncryptionKeyFingerprint: string(participant.EncryptionKeyFingerprint),
			keyIdentityKeyFingerprint:   string(participant.IdentityKeyFingerprint),
			keySeat:                     participant.Seat,
			keySignerID:                 participant.SignerID.String(),
		})
	}

	file := map[string]any{
		keyCanonicalHex: hex.EncodeToString(vault.Canonical()),
		keyManifest: map[string]any{
			keyAccessRule: map[string]any{
				keyOptional:  uuidStrings(vault.AccessRule.Optional),
				keyRequired:  uuidStrings(vault.AccessRule.Required),
				keyThreshold: vault.AccessRule.Threshold,
			},
			keyChange:            string(vault.Change),
			keyCreatedAtUnixMs:   vault.CreatedAtUnixMs,
			keyExpiresAtUnixMs:   vault.ExpiresAtUnixMs,
			keyParticipants:      participants,
			keyPreviousVaultHash: vault.PreviousVaultHash,
			keySequence:          vault.Sequence,
			keyVaultID:           vault.VaultID.String(),
			keyVersion:           vault.Version,
		},
		keyNote:      noteVaultManifestV2,
		keyVaultHash: vault.Hash(),
	}

	return marshalVector(file)
}

// buildAccountManifestVector produces account_manifest.json: the demo
// account inside the vault of vault_manifest.json.
func buildAccountManifestVector() ([]byte, error) {
	account := demoAccountManifest()

	file := map[string]any{
		keyAccountManifestHash: account.Hash(),
		keyCanonicalHex:        hex.EncodeToString(account.Canonical()),
		keyManifest: map[string]any{
			keyAccountID:       account.AccountID.String(),
			keyAddressFormat:   string(account.AddressFormat),
			keyCreatedAtUnixMs: account.CreatedAtUnixMs,
			keyExpiresAtUnixMs: account.ExpiresAtUnixMs,
			keyKeyEpoch:        account.KeyEpoch,
			keyProtocol: map[string]any{
				keyBackend:        account.Protocol.Backend,
				keyBackendVersion: account.Protocol.BackendVersion,
				keyCurve:          string(account.Protocol.Curve),
				keyScheme:         string(account.Protocol.Scheme),
				keySuite:          string(account.Protocol.Suite),
			},
			keyVaultHash: account.VaultHash,
			keyVersion:   account.Version,
		},
		keyNote: noteAccountManifest,
	}

	return marshalVector(file)
}

// buildActivationChallengeVector produces activation_challenge.json: the
// demo account's activation challenge, the one the certificate's first
// activation test answers and attestation.json's second record attests.
func buildActivationChallengeVector() ([]byte, error) {
	challenge := artifacts.ActivationChallenge{
		Version:             artifacts.ActivationChallengeVersion,
		AccountID:           mustParseUUID(demoAccountIDString),
		AccountManifestHash: demoAccountManifest().Hash(),
		KeyEpoch:            0,
		AttemptID:           mustParseUUID(demoActivationAttemptIDString),
		PublicKey:           mustHex(dkgPublicKeyHex),
		Nonce:               activationNonceFor(0),
	}

	file := map[string]any{
		keyCanonicalHex: hex.EncodeToString(challenge.Canonical()),
		keyChallenge: map[string]any{
			keyAccountID:           challenge.AccountID.String(),
			keyAccountManifestHash: challenge.AccountManifestHash,
			keyAttemptID:           challenge.AttemptID.String(),
			keyKeyEpoch:            challenge.KeyEpoch,
			keyNonceHex:            hex.EncodeToString(challenge.Nonce),
			keyPublicKeyHex:        hex.EncodeToString(challenge.PublicKey),
			keyVersion:             challenge.Version,
		},
		keyDomain: string(canonical.DomainActivationChallenge),
		keyHash:   challenge.Hash(),
		keyNote:   noteActivationChallenge,
	}

	return marshalVector(file)
}

// buildAttestationVector produces attestation.json: the owner's DKG
// attestation of the demo account and the owner's attestation of the first
// activation self-test, both taken straight from the demo certificate.
func buildAttestationVector() ([]byte, error) {
	cert, err := demoCertificate()
	if err != nil {
		return nil, err
	}

	ownerID := mustParseUUID(demoOwnerIDString)

	pub, _ := seededIdentity(demoOwnerSeed)

	activation, err := ownerActivationAttestation(cert, ownerID)
	if err != nil {
		return nil, err
	}

	dkg := cert.DKGAttestations[0]

	file := map[string]any{
		keyActivationAttestation: map[string]any{
			keyAccountID:            activation.AccountID.String(),
			keyAccountManifestHash:  activation.AccountManifestHash,
			keyAttemptID:            activation.AttemptID.String(),
			keyCanonicalHex:         hex.EncodeToString(activation.Canonical()),
			keyChallengeHash:        activation.ChallengeHash,
			keyCreatedAtUnixMs:      activation.CreatedAtUnixMs,
			keyDomain:               string(canonical.DomainActivationAttestation),
			keyIdentityPublicKeyHex: hex.EncodeToString(pub),
			keyIdentitySignatureHex: hex.EncodeToString(activation.IdentitySignature),
			keyKeyEpoch:             activation.KeyEpoch,
			keyQuorumSignerIDs:      uuidStrings(activation.QuorumSignerIDs),
			keySeedHex:              seededHex(demoOwnerSeed),
			keySignerID:             activation.SignerID.String(),
			keyVersion:              activation.Version,
		},
		keyDKGAttestation: map[string]any{
			keyAccountID:            dkg.AccountID.String(),
			keyAccountManifestHash:  dkg.AccountManifestHash,
			keyAddress:              dkg.Address,
			keyAttemptID:            dkg.AttemptID.String(),
			keyCanonicalHex:         hex.EncodeToString(dkg.Canonical()),
			keyCreatedAtUnixMs:      dkg.CreatedAtUnixMs,
			keyDomain:               string(canonical.DomainDKGAttestation),
			keyIdentityPublicKeyHex: hex.EncodeToString(dkg.IdentityPublicKey),
			keyIdentitySignatureHex: hex.EncodeToString(dkg.IdentitySignature),
			keyKeyEpoch:             dkg.KeyEpoch,
			keyPublicKeyHex:         hex.EncodeToString(dkg.PublicKey),
			keySeedHex:              seededHex(demoOwnerSeed),
			keySignerID:             dkg.SignerID.String(),
			keyVersion:              dkg.Version,
		},
		keyNote:    noteAttestation,
		keyWarning: warningTestSeed,
	}

	return marshalVector(file)
}

// buildKeyAttestationVector produces key_attestation.json: the owner's key
// attestation of the demo account on its seat, for a key that came out of
// the key generation, and the owner's attestation of the same key restored
// at the next key epoch, which names the certificate it continues.
func buildKeyAttestationVector() ([]byte, error) {
	attestation, err := demoOwnerKeyAttestation()
	if err != nil {
		return nil, err
	}

	restored, err := demoOwnerRestoredKeyAttestation()
	if err != nil {
		return nil, err
	}

	file := map[string]any{
		keyKeyAttestation:         keyAttestationRecord(attestation),
		keyRestoredKeyAttestation: keyAttestationRecord(restored),
		keyNote:                   noteKeyAttestation,
		keyWarning:                warningTestSeed,
	}

	return marshalVector(file)
}

// keyAttestationRecord is one key attestation of key_attestation.json,
// signed by the demo owner.
func keyAttestationRecord(attestation *artifacts.KeyAttestation) map[string]any {
	return map[string]any{
		keyAccountID:            attestation.AccountID.String(),
		keyAccountManifestHash:  attestation.AccountManifestHash,
		keyAddress:              attestation.Address,
		keyAttemptID:            attestation.AttemptID.String(),
		keyBaseCertificateHash:  attestation.BaseCertificateHash,
		keyCanonicalHex:         hex.EncodeToString(attestation.Canonical()),
		keyCreatedAtUnixMs:      attestation.CreatedAtUnixMs,
		keyDomain:               string(canonical.DomainKeyAttestation),
		keyIdentityPublicKeyHex: hex.EncodeToString(attestation.IdentityPublicKey),
		keyIdentitySignatureHex: hex.EncodeToString(attestation.IdentitySignature),
		keyKeyEpoch:             attestation.KeyEpoch,
		keyOrigin:               string(attestation.Origin),
		keyOwnPublicShareHex:    hex.EncodeToString(attestation.OwnPublicShare),
		keyPublicKeyHex:         hex.EncodeToString(attestation.PublicKey),
		keySeat:                 attestation.Seat,
		keySeedHex:              seededHex(demoOwnerSeed),
		keySignerID:             attestation.SignerID.String(),
		keyVersion:              attestation.Version,
	}
}

// ownerActivationAttestation finds the owner's attestation among the first
// activation test's records -- the quorum {owner, limits} the demo rule's
// first minimal quorum names.
func ownerActivationAttestation(
	cert *artifacts.AccountCertificate,
	ownerID uuid.UUID,
) (*artifacts.ActivationAttestation, error) {
	for _, attestation := range cert.ActivationTests[0].Attestations {
		if attestation.SignerID == ownerID {
			return attestation, nil
		}
	}

	return nil, errOwnerAttestedNothing
}

// buildAuditVector produces audit_event.json: three links of the owner's
// chain, signed in order so each event's previous_event_hash is the signed
// hash of its predecessor.
func buildAuditVector() ([]byte, error) {
	pub, priv := seededIdentity(demoOwnerSeed)

	events, err := linkAndSign(priv, auditChainEvents())
	if err != nil {
		return nil, err
	}

	records := make([]map[string]any, 0, len(events))
	for _, event := range events {
		records = append(records, map[string]any{
			keyAccountID:            optionalUUID(event.AccountID),
			keyCanonicalHex:         hex.EncodeToString(event.Canonical()),
			keyCreatedAtUnixMs:      event.CreatedAtUnixMs,
			keyEventID:              event.EventID.String(),
			keyEventPayloadHash:     event.EventPayloadHash,
			keyEventType:            string(event.EventType),
			keyHash:                 event.Hash(),
			keyIdentitySignatureHex: hex.EncodeToString(event.IdentitySignature),
			keyPreviousEventHash:    event.PreviousEventHash,
			keySequence:             event.Sequence,
			keySignerID:             event.SignerID.String(),
			keyVaultID:              optionalUUID(event.VaultID),
			keyVersion:              event.Version,
		})
	}

	file := map[string]any{
		keyDomain:       string(canonical.DomainAuditEvent),
		keyEvents:       records,
		keyNote:         noteAuditEvent,
		keyPublicKeyHex: hex.EncodeToString(pub),
		keySeedHex:      seededHex(demoOwnerSeed),
		keySignerID:     demoOwnerIDString,
		keyWarning:      warningTestSeed,
	}

	return marshalVector(file)
}

// auditChainEvents is the unsigned three-event history: a signer
// initialising, an invitation naming its vault, and a ceremony naming both
// the vault and the account it created.
func auditChainEvents() []artifacts.AuditEvent {
	ownerID := mustParseUUID(demoOwnerIDString)

	return []artifacts.AuditEvent{
		{
			Version:           artifacts.AuditEventVersion,
			EventID:           auditEventID(0),
			SignerID:          ownerID,
			Sequence:          0,
			PreviousEventHash: "",
			EventType:         artifacts.EventSignerInitialized,
			EventPayloadHash:  "",
			CreatedAtUnixMs:   demoCreatedAtUnixMs,
			VaultID:           uuid.Nil,
			AccountID:         uuid.Nil,
			IdentitySignature: nil,
		},
		{
			Version:           artifacts.AuditEventVersion,
			EventID:           auditEventID(1),
			SignerID:          ownerID,
			Sequence:          1,
			PreviousEventHash: "",
			EventType:         artifacts.EventInvitationReceived,
			EventPayloadHash:  auditPayloadHash,
			CreatedAtUnixMs:   demoCreatedAtUnixMs + auditEventStepMs,
			VaultID:           mustParseUUID(demoVaultIDString),
			AccountID:         uuid.Nil,
			IdentitySignature: nil,
		},
		{
			Version:           artifacts.AuditEventVersion,
			EventID:           auditEventID(auditEventCeremonySequence),
			SignerID:          ownerID,
			Sequence:          auditEventCeremonySequence,
			PreviousEventHash: "",
			EventType:         artifacts.EventCeremonySucceeded,
			EventPayloadHash:  auditPayloadHash,
			CreatedAtUnixMs:   demoCreatedAtUnixMs + 2*auditEventStepMs,
			VaultID:           mustParseUUID(demoVaultIDString),
			AccountID:         mustParseUUID(demoAccountIDString),
			IdentitySignature: nil,
		},
	}
}

// linkAndSign signs each event in order, overwriting PreviousEventHash for
// every element after the first with the previous signed event's hash.
func linkAndSign(
	priv identity.PrivateKey,
	events []artifacts.AuditEvent,
) ([]*artifacts.AuditEvent, error) {
	signed := make([]*artifacts.AuditEvent, 0, len(events))

	for i := range events {
		if i > 0 {
			events[i].PreviousEventHash = signed[i-1].Hash()
		}

		event, err := artifacts.NewAuditEvent(priv, events[i])
		if err != nil {
			return nil, fmt.Errorf("signing audit event %d: %w", i, err)
		}

		signed = append(signed, event)
	}

	return signed, nil
}

// auditEventID returns the fixed event id of chain position n: the base id
// with its last byte walked up from 0x31.
func auditEventID(n int) uuid.UUID {
	id := mustParseUUID(demoAuditBaseIDString)
	id[15] = auditEventFirstByte + byte(n)

	return id
}

// buildCertificateVector produces certificate.json: the demo certificate's
// own summary fields, the activation tests by the values that identify them,
// and the exact canonical bytes and hash.
func buildCertificateVector() ([]byte, error) {
	cert, err := demoCertificate()
	if err != nil {
		return nil, err
	}

	activationTests := make([]map[string]any, 0, len(cert.ActivationTests))
	for _, test := range cert.ActivationTests {
		activationTests = append(activationTests, map[string]any{
			keyChallengeHash:   test.ChallengeHash,
			keyQuorumSignerIDs: uuidStrings(test.QuorumSignerIDs),
			keySignatureHex:    hex.EncodeToString(test.Signature),
		})
	}

	attestationSigners := make([]string, 0, len(cert.DKGAttestations))
	for _, attestation := range cert.DKGAttestations {
		attestationSigners = append(attestationSigners, attestation.SignerID.String())
	}

	acceptanceSigners := make([]string, 0, len(cert.Acceptances))
	for _, acceptance := range cert.Acceptances {
		acceptanceSigners = append(acceptanceSigners, acceptance.SignerID.String())
	}

	file := map[string]any{
		keyAcceptanceSignerIDs:     acceptanceSigners,
		keyAccountID:               cert.AccountID.String(),
		keyAccountManifestHash:     cert.AccountManifestHash,
		keyActivationTests:         activationTests,
		keyAddress:                 cert.Address,
		keyCanonicalHex:            hex.EncodeToString(cert.Canonical()),
		keyCertificateHash:         cert.Hash(),
		keyCreatedAtUnixMs:         cert.CreatedAtUnixMs,
		keyDKGAttemptID:            cert.DKGAttemptID.String(),
		keyDKGAttestationSignerIDs: attestationSigners,
		keyDomain:                  string(canonical.DomainAccountCertificate),
		keyKeyEpoch:                cert.KeyEpoch,
		keyNote:                    noteCertificate,
		keyPublicKeyHex:            hex.EncodeToString(cert.PublicKey),
		keyVaultHash:               cert.VaultHash,
		keyVersion:                 cert.Version,
	}

	return marshalVector(file)
}

// buildCertificateV2Vector produces certificate_v2.json: the layout-2 demo
// certificate's own summary fields, its lineage by vault hash, its key
// attestations by holder, seat, share and origin, the activation tests by
// the values that identify them, and the exact canonical bytes and hash.
func buildCertificateV2Vector() ([]byte, error) {
	cert, err := demoCertificateV2()
	if err != nil {
		return nil, err
	}

	lineage := make([]string, 0, len(cert.Lineage))
	for _, entry := range cert.Lineage {
		lineage = append(lineage, entry.Manifest.Hash())
	}

	holdings := make([]map[string]any, 0, len(cert.KeyAttestations))
	for _, attestation := range cert.KeyAttestations {
		holdings = append(holdings, map[string]any{
			keyOrigin:            string(attestation.Origin),
			keyOwnPublicShareHex: hex.EncodeToString(attestation.OwnPublicShare),
			keySeat:              attestation.Seat,
			keySignerID:          attestation.SignerID.String(),
		})
	}

	acceptanceSigners := make([]string, 0, len(cert.Acceptances))
	for _, acceptance := range cert.Acceptances {
		acceptanceSigners = append(acceptanceSigners, acceptance.SignerID.String())
	}

	file := map[string]any{
		keyAcceptanceSignerIDs:     acceptanceSigners,
		keyAccountID:               cert.AccountID.String(),
		keyAccountManifestHash:     cert.AccountManifestHash,
		keyActivationTests:         activationTestRecords(cert),
		keyAddress:                 cert.Address,
		keyCanonicalHex:            hex.EncodeToString(cert.Canonical()),
		keyCertificateHash:         cert.Hash(),
		keyCreatedAtUnixMs:         cert.CreatedAtUnixMs,
		keyDKGAttemptID:            cert.DKGAttemptID.String(),
		keyDomain:                  string(canonical.DomainAccountCertificate),
		keyKeyAttestations:         holdings,
		keyKeyEpoch:                cert.KeyEpoch,
		keyLineageVaultHashes:      lineage,
		keyNote:                    noteCertificateV2,
		keyPreviousCertificateHash: cert.PreviousCertificateHash,
		keyPublicKeyHex:            hex.EncodeToString(cert.PublicKey),
		keyVaultHash:               cert.VaultHash,
		keyVersion:                 cert.Version,
	}

	return marshalVector(file)
}

// activationTestRecords lists a certificate's activation tests by the values
// that identify them.
func activationTestRecords(cert *artifacts.AccountCertificate) []map[string]any {
	records := make([]map[string]any, 0, len(cert.ActivationTests))
	for _, test := range cert.ActivationTests {
		records = append(records, map[string]any{
			keyChallengeHash:   test.ChallengeHash,
			keyQuorumSignerIDs: uuidStrings(test.QuorumSignerIDs),
			keySignatureHex:    hex.EncodeToString(test.Signature),
		})
	}

	return records
}

// buildCertificateAcceptanceVector produces certificate_acceptance.json: the
// owner's acceptance, the first of the three the demo certificate carries.
func buildCertificateAcceptanceVector() ([]byte, error) {
	cert, err := demoCertificate()
	if err != nil {
		return nil, err
	}

	ownerID := mustParseUUID(demoOwnerIDString)

	acceptance, err := ownerCertificateAcceptance(cert, ownerID)
	if err != nil {
		return nil, err
	}

	pub, _ := seededIdentity(demoOwnerSeed)

	file := map[string]any{
		keyAcceptance: map[string]any{
			keyAccountID:           acceptance.AccountID.String(),
			keyAccountManifestHash: acceptance.AccountManifestHash,
			keyCertificateHash:     acceptance.CertificateHash,
			keyCreatedAtUnixMs:     acceptance.CreatedAtUnixMs,
			keyKeyEpoch:            acceptance.KeyEpoch,
			keySignerID:            acceptance.SignerID.String(),
			keyVersion:             acceptance.Version,
		},
		keyCanonicalHex:         hex.EncodeToString(acceptance.Canonical()),
		keyDomain:               string(canonical.DomainCertificateAcceptance),
		keyIdentityPublicKeyHex: hex.EncodeToString(pub),
		keyIdentitySignatureHex: hex.EncodeToString(acceptance.IdentitySignature),
		keyNote:                 noteCertificateAcceptance,
		keySeedHex:              seededHex(demoOwnerSeed),
		keyWarning:              warningTestSeed,
	}

	return marshalVector(file)
}

// ownerCertificateAcceptance finds the owner's acceptance among the
// certificate's three.
func ownerCertificateAcceptance(
	cert *artifacts.AccountCertificate,
	ownerID uuid.UUID,
) (*artifacts.CertificateAcceptance, error) {
	for _, acceptance := range cert.Acceptances {
		if acceptance.SignerID == ownerID {
			return acceptance, nil
		}
	}

	return nil, errOwnerAcceptedNothing
}

// buildCertificateFileVector produces certificate_file.json: the container
// the demo certificate ships in, bytes and all.
func buildCertificateFileVector() ([]byte, error) {
	cert, err := demoCertificate()
	if err != nil {
		return nil, err
	}

	acceptanceSigners := make([]string, 0, len(cert.Acceptances))
	for _, acceptance := range cert.Acceptances {
		acceptanceSigners = append(acceptanceSigners, acceptance.SignerID.String())
	}

	file := map[string]any{
		keyAcceptanceSignerIDs: acceptanceSigners,
		keyCertificateHash:     cert.Hash(),
		keyContainerHex:        hex.EncodeToString(cert.EncodeFile()),
		keyContainerVersion:    artifacts.CertificateFileVersion,
		keyNote:                noteCertificateFile,
	}

	return marshalVector(file)
}

// buildEnrollmentVector produces enrollment_challenge.json: the signed
// pairing bundle, both of whose keys sit under the one signature.
func buildEnrollmentVector() ([]byte, error) {
	pub, priv := seededIdentity(demoOwnerSeed)

	bundle, err := artifacts.NewEnrollmentChallenge(
		priv,
		mustParseUUID(demoOwnerIDString),
		mustParseUUID(demoHubIDString),
		[]byte(demoEnrollmentChallenge),
		pub,
		demoEncryptionPublicKey(),
		demoCreatedAtUnixMs,
	)
	if err != nil {
		return nil, fmt.Errorf("enrollment challenge: %w", err)
	}

	file := map[string]any{
		keyCanonicalHex: hex.EncodeToString(bundle.Canonical()),
		keyDomain:       string(canonical.DomainEnrollmentChallenge),
		keyEnrollmentChallenge: map[string]any{
			keyChallengeHex:           hex.EncodeToString(bundle.Challenge),
			keyEncryptionPublicKeyHex: hex.EncodeToString(bundle.EncryptionPublicKey),
			keyHubID:                  bundle.HubID.String(),
			keyProtocolVersion:        uint64(bundle.ProtocolVersion),
			keySignedAtUnixMs:         bundle.SignedAtUnixMs,
			keySignerID:               bundle.SignerID.String(),
			keyVersion:                bundle.Version,
		},
		keyIdentityPublicKeyHex: hex.EncodeToString(pub),
		keyIdentitySignatureHex: hex.EncodeToString(bundle.IdentitySignature),
		keyNote:                 noteEnrollment,
		keySeedHex:              seededHex(demoOwnerSeed),
		keyWarning:              warningTestSeed,
	}

	return marshalVector(file)
}

// demoEncryptionPublicKey is a 32-byte stand-in X25519 key: this module
// never verifies an encryption key, only signs over its bytes.
func demoEncryptionPublicKey() []byte {
	key := make([]byte, encryptionKeySize)

	for i := range key {
		key[i] = encryptionKeyFirstByte + byte(i)
	}

	return key
}

// buildHelloVector produces hello.json: both signed halves of the pairing
// handshake, the signer's over the hub's nonce and the hub's over its own.
// The signer runs 0.10.1 with three capabilities; the hub tells it the
// status the demo policy gives that release at the hello's time.
func buildHelloVector() ([]byte, error) {
	signerPub, signerPriv := seededIdentity(demoOwnerSeed)
	hubPub, hubPriv := seededIdentity(demoHubSeed)

	signerRelease := support.Release{Major: 0, Minor: demoPolicyNewMinor, Patch: demoPolicyMinimumPatch - 1}
	hubRelease := support.Release{Major: 0, Minor: demoPolicyNewMinor, Patch: demoPolicyLatestPatch}
	capabilities := []support.Capability{
		support.AccountDKGV1, support.FamilyV1(protocol.FamilyEVM), support.TransactionSignV1,
	}

	status, err := demoHelloStatus(hubPriv, signerRelease)
	if err != nil {
		return nil, err
	}

	signerHello, err := artifacts.NewSignerHelloBody(
		signerPriv,
		mustParseUUID(demoOwnerIDString),
		mustParseUUID(demoHubIDString),
		[]byte(demoSignerHelloHubNonce),
		demoSessionGeneration,
		demoCreatedAtUnixMs,
		signerRelease,
		capabilities,
	)
	if err != nil {
		return nil, fmt.Errorf("signer hello: %w", err)
	}

	hubHello, err := artifacts.NewHubHelloBody(
		hubPriv,
		mustParseUUID(demoHubIDString),
		mustParseUUID(demoOwnerIDString),
		hubPub,
		[]byte(demoHubHelloNonce),
		demoCreatedAtUnixMs,
		hubRelease,
		status,
	)
	if err != nil {
		return nil, fmt.Errorf("hub hello: %w", err)
	}

	file := map[string]any{
		keyHubHelloBody:    hubHelloRecord(hubHello, hubPub),
		keyNote:            noteHello,
		keySignerHelloBody: signerHelloRecord(signerHello, signerPub),
		keyWarning:         warningTestSeed,
	}

	return marshalVector(file)
}

// hubHelloRecord is the recorded form of the demo hub hello.
func hubHelloRecord(hubHello *artifacts.HubHelloBody, hubPub identity.PublicKey) map[string]any {
	return map[string]any{
		keyCanonicalHex:            hex.EncodeToString(hubHello.Canonical()),
		keyDetail:                  hubHello.Support.Detail,
		keyDomain:                  string(canonical.DomainHubHello),
		keyHubID:                   hubHello.HubID.String(),
		keyHubIdentityPublicKeyHex: hex.EncodeToString(hubHello.HubIdentityPublicKey),
		keyHubRelease:              hubHello.HubRelease.String(),
		keyIdentityPublicKeyHex:    hex.EncodeToString(hubPub),
		keyIdentitySignatureHex:    hex.EncodeToString(hubHello.IdentitySignature),
		keyLatestRelease:           hubHello.Support.LatestRelease.String(),
		keyNonceHex:                hex.EncodeToString(hubHello.Nonce),
		keyProtocolVersion:         uint64(hubHello.ProtocolVersion),
		keyReason:                  string(hubHello.Support.Reason),
		keySeedHex:                 seededHex(demoHubSeed),
		keySentAtUnixMs:            hubHello.SentAtUnixMs,
		keySignerID:                hubHello.SignerID.String(),
		keyState:                   uint64(hubHello.Support.State),
		keySupportedUntilUnixMs:    hubHello.Support.SupportedUntilUnixMs,
		keyUpdateRequired:          hubHello.Support.UpdateRequired,
		keyVersion:                 hubHello.Version,
	}
}

// signerHelloRecord is the recorded form of the demo signer hello.
func signerHelloRecord(signerHello *artifacts.SignerHelloBody, signerPub identity.PublicKey) map[string]any {
	return map[string]any{
		keyCanonicalHex:         hex.EncodeToString(signerHello.Canonical()),
		keyCapabilities:         capabilityStrings(signerHello.Capabilities),
		keyDomain:               string(canonical.DomainSignerHello),
		keyHubID:                signerHello.HubID.String(),
		keyHubNonceHex:          hex.EncodeToString(signerHello.HubNonce),
		keyIdentityPublicKeyHex: hex.EncodeToString(signerPub),
		keyIdentitySignatureHex: hex.EncodeToString(signerHello.IdentitySignature),
		keyProtocolVersion:      uint64(signerHello.ProtocolVersion),
		keyRelease:              signerHello.Release.String(),
		keySeedHex:              seededHex(demoOwnerSeed),
		keySentAtUnixMs:         signerHello.SentAtUnixMs,
		keySessionGeneration:    signerHello.SessionGeneration,
		keySignerID:             signerHello.SignerID.String(),
		keyVersion:              signerHello.Version,
	}
}

// demoHelloStatus is the status the demo policy gives release at the
// hello's time.
func demoHelloStatus(hubPriv identity.PrivateKey, release support.Release) (support.Status, error) {
	policy, err := support.NewPolicy(hubPriv, mustParseUUID(demoHubIDString), demoCreatedAtUnixMs, demoPolicyLines())
	if err != nil {
		return support.Status{}, fmt.Errorf("hello support policy: %w", err)
	}

	verdict := policy.Evaluate(release, demoCreatedAtUnixMs)
	if !verdict.Admitted {
		return support.Status{}, errDemoHelloRefused
	}

	return verdict.Status, nil
}

// capabilityStrings returns the capability names as plain strings.
func capabilityStrings(capabilities []support.Capability) []string {
	out := make([]string, 0, len(capabilities))
	for _, capability := range capabilities {
		out = append(out, string(capability))
	}

	return out
}

// buildIntentVector produces tx_intent.json: the demo Sepolia transfer
// intent, whose payload only the chain family decodes.
func buildIntentVector() ([]byte, error) {
	intent := demoIntent()

	file := map[string]any{
		keyCanonicalHex: hex.EncodeToString(intent.Canonical()),
		keyDomain:       string(canonical.DomainTxIntent),
		keyIntent: map[string]any{
			keyAccountID:           intent.AccountID.String(),
			keyAccountManifestHash: intent.AccountManifestHash,
			keyChainGID:            intent.ChainGID,
			keyCreatedAtUnixMs:     intent.CreatedAtUnixMs,
			keyExpiresAtUnixMs:     intent.ExpiresAtUnixMs,
			keyIntentID:            intent.IntentID.String(),
			keyKeyEpoch:            intent.KeyEpoch,
			keyKind:                string(intent.Kind),
			keyPayloadHex:          hex.EncodeToString(intent.Payload),
			keyVersion:             intent.Version,
		},
		keyIntentHash: intent.Hash(),
		keyNote:       noteIntent,
	}

	return marshalVector(file)
}

// buildApprovalVector produces transaction_approval.json: the owner's
// acceptance of the intent in tx_intent.json, bound to it by intent_hash.
func buildApprovalVector() ([]byte, error) {
	intent := demoIntent()

	pub, priv := seededIdentity(demoOwnerSeed)

	approval, err := artifacts.NewTransactionApproval(
		priv,
		mustParseUUID(demoOwnerIDString),
		mustParseUUID(demoAccountIDString),
		intent.IntentID,
		intent.Hash(),
		intent.AccountManifestHash,
		intent.KeyEpoch,
		artifacts.DecisionAccepted,
		demoCreatedAtUnixMs,
	)
	if err != nil {
		return nil, fmt.Errorf("transaction approval: %w", err)
	}

	file := map[string]any{
		keyApproval: map[string]any{
			keyAccountID:           approval.AccountID.String(),
			keyAccountManifestHash: approval.AccountManifestHash,
			keyDecidedAtUnixMs:     approval.DecidedAtUnixMs,
			keyDecision:            string(approval.Decision),
			keyIntentHash:          approval.IntentHash,
			keyIntentID:            approval.IntentID.String(),
			keyKeyEpoch:            approval.KeyEpoch,
			keySignerID:            approval.SignerID.String(),
			keyVersion:             approval.Version,
		},
		keyCanonicalHex:         hex.EncodeToString(approval.Canonical()),
		keyDomain:               string(canonical.DomainTransactionApproval),
		keyIdentityPublicKeyHex: hex.EncodeToString(pub),
		keyIdentitySignatureHex: hex.EncodeToString(approval.IdentitySignature),
		keyNote:                 noteApproval,
		keySeedHex:              seededHex(demoOwnerSeed),
		keyWarning:              warningTestSeed,
	}

	return marshalVector(file)
}

// buildResultVector produces transaction_result.json: the recorded output of
// one signing attempt over the demo intent.
func buildResultVector() ([]byte, error) {
	result := demoResult()

	file := map[string]any{
		keyCanonicalHex: hex.EncodeToString(result.Canonical()),
		keyDomain:       string(canonical.DomainTransactionResult),
		keyNote:         noteResult,
		keyResult: map[string]any{
			keyAccountID:           result.AccountID.String(),
			keyAccountManifestHash: result.AccountManifestHash,
			keyAttemptID:           result.AttemptID.String(),
			keyIntentHash:          result.IntentHash,
			keyIntentID:            result.IntentID.String(),
			keyKeyEpoch:            result.KeyEpoch,
			keyRawTransactionHex:   hex.EncodeToString(result.RawTransaction),
			keyTransactionHash:     result.TransactionHash,
			keyVersion:             result.Version,
		},
		keyResultHash: result.Hash(),
	}

	return marshalVector(file)
}

// buildVaultAcceptanceVector produces vault_acceptance.json: the owner's
// acceptance of the demo vault.
func buildVaultAcceptanceVector() ([]byte, error) {
	pub, priv := seededIdentity(demoOwnerSeed)

	acceptance, err := artifacts.NewVaultAcceptance(
		priv,
		demoVault().Hash(),
		mustParseUUID(demoOwnerIDString),
		artifacts.DecisionAccepted,
		demoCreatedAtUnixMs,
	)
	if err != nil {
		return nil, fmt.Errorf("vault acceptance: %w", err)
	}

	file := map[string]any{
		keyAcceptance: map[string]any{
			keyDecidedAtUnixMs: acceptance.DecidedAtUnixMs,
			keyDecision:        string(acceptance.Decision),
			keySignerID:        acceptance.SignerID.String(),
			keyVaultHash:       acceptance.VaultHash,
			keyVersion:         acceptance.Version,
		},
		keyCanonicalHex:         hex.EncodeToString(acceptance.Canonical()),
		keyDomain:               string(canonical.DomainVaultAcceptance),
		keyIdentitySignatureHex: hex.EncodeToString(acceptance.IdentitySignature),
		keyNote:                 noteVaultAcceptance,
		keyPublicKeyHex:         hex.EncodeToString(pub),
		keySeedHex:              seededHex(demoOwnerSeed),
		keyWarning:              warningTestSeed,
	}

	return marshalVector(file)
}

// uuidStrings renders signer-id lists for the files' arrays.
func uuidStrings(ids []uuid.UUID) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, id.String())
	}

	return out
}

// optionalUUID renders an optional subject id the way the audit file records
// one: the empty string is the absent value, which is uuid.Nil.
func optionalUUID(id uuid.UUID) string {
	if id == uuid.Nil {
		return ""
	}

	return id.String()
}
