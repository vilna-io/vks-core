package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"

	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
)

// buildEnvelopeVector produces envelope.json.
//
// Everything up to sample_envelope is derived: both key pairs from their
// recorded seeds, the header from the demo ids, and header_canonical_hex
// from the header itself. sample_envelope is the one block in this module's
// vectors that CANNOT be regenerated -- HPKE's ephemeral KEM key pair has no
// seedable hook (see the file's own note) -- so its three byte strings are
// literals, and the only things computed about them are their lengths.
func buildEnvelopeVector() ([]byte, error) {
	senderSeed := bytes.Repeat([]byte{demoEnvelopeSenderSeedByte}, ed25519.SeedSize)

	senderPub, _, err := identity.Generate(bytes.NewReader(senderSeed))
	if err != nil {
		return nil, fmt.Errorf("envelope: %w", err)
	}

	recipientSeed := bytes.Repeat([]byte{demoEnvelopeRecipientSeedByte}, ed25519.SeedSize)

	recipientPub, _, err := envelope.GenerateEncryptionKey(bytes.NewReader(recipientSeed))
	if err != nil {
		return nil, fmt.Errorf("envelope: %w", err)
	}

	header := demoEnvelopeHeader()

	encapsulation := mustHex(sampleEncapsulationHex)
	ciphertext := mustHex(sampleCiphertextHex)
	signature := mustHex(sampleSenderSignatureHex)

	file := map[string]any{
		keyHeader: map[string]any{
			keyAccountID:           header.AccountID.String(),
			keyAccountManifestHash: header.AccountManifestHash,
			keyAttemptID:           header.AttemptID.String(),
			keyCreatedAtUnixMs:     header.CreatedAtUnixMs,
			keyExpiresAtUnixMs:     header.ExpiresAtUnixMs,
			keyKeyEpoch:            header.KeyEpoch,
			keyMessageID:           header.MessageID.String(),
			keyProtocolVersion:     uint64(header.ProtocolVersion),
			keyRecipientSignerID:   header.RecipientSignerID.String(),
			keyRound:               header.Round,
			keySenderSignerID:      header.SenderSignerID.String(),
			keySequence:            header.Sequence,
			keySuite:               string(header.Suite),
			keyVersion:             header.Version,
		},
		keyHeaderCanonicalHex: hex.EncodeToString(header.Canonical()),
		keyNote:               noteEnvelope,
		keyPlaintextHex:       hex.EncodeToString([]byte(demoPlaintext)),
		keyRecipientEncryption: map[string]any{
			keyFingerprint:  string(recipientPub.Fingerprint()),
			keyPublicKeyHex: hex.EncodeToString(recipientPub),
			keySeedHex:      hex.EncodeToString(recipientSeed),
		},
		keySampleEnvelope: map[string]any{
			keyCiphertextHex:      sampleCiphertextHex,
			keyCiphertextLen:      len(ciphertext),
			keyEncapsulationHex:   sampleEncapsulationHex,
			keyEncapsulationLen:   len(encapsulation),
			keyNote:               noteEnvelopeSample,
			keySenderSignatureHex: sampleSenderSignatureHex,
			keySenderSignatureLen: len(signature),
		},
		keySenderIdentity: map[string]any{
			keyFingerprint:  string(senderPub.Fingerprint()),
			keyPublicKeyHex: hex.EncodeToString(senderPub),
			keySeedHex:      hex.EncodeToString(senderSeed),
		},
	}

	return marshalVector(file)
}

// demoEnvelopeHeader builds the envelope header the vector records: the
// demo account's second key epoch, the owner sealing to the manager, one
// round, one sequence.
func demoEnvelopeHeader() envelope.Header {
	return envelope.Header{
		Version:             envelope.HeaderVersion,
		ProtocolVersion:     protocol.SignerProtocolV1,
		MessageID:           mustParseUUID(demoEnvelopeMessageIDString),
		AccountID:           mustParseUUID(demoAccountIDString),
		AccountManifestHash: demoAccountManifest().Hash(),
		KeyEpoch:            demoEnvelopeKeyEpoch,
		AttemptID:           mustParseUUID(demoEnvelopeAttemptIDString),
		Suite:               protocol.SuiteCBMPCEcdsaMPACv1,
		SenderSignerID:      mustParseUUID(demoOwnerIDString),
		RecipientSignerID:   mustParseUUID(demoManagerIDString),
		Round:               demoEnvelopeRound,
		Sequence:            demoEnvelopeSequence,
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
		ExpiresAtUnixMs:     demoEnvelopeExpiresAtUnixMs,
	}
}

// The envelope header's fixed business values: the demo account's second key
// epoch, one round, one sequence. They are header content, not loop state,
// so they live with the producer rather than the shared demo fixtures.
const (
	demoEnvelopeKeyEpoch uint64 = 1
	demoEnvelopeRound    uint64 = 1
	demoEnvelopeSequence uint64 = 1
)
