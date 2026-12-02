package artifacts_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"
)

// auditPayloadHash is a stand-in EventPayloadHash: audit events carry a hash
// of their payload, never the payload, so the value's only requirement is
// that it be a well-formed hash string.
const auditPayloadHash = "sha256:" + "0000000000000000000000000000000000000000000000000000000000000000"

// linkAndSign signs each event in order, overwriting PreviousEventHash for
// every element after the first with the previous signed event's Hash().
// events[0].PreviousEventHash is left exactly as the caller gave it, so a
// test can hand the head a predecessor it should not have.
func linkAndSign(t *testing.T, priv identity.PrivateKey, events []artifacts.AuditEvent) []*artifacts.AuditEvent {
	t.Helper()

	out := make([]*artifacts.AuditEvent, 0, len(events))

	for i, event := range events {
		if i > 0 {
			event.PreviousEventHash = out[i-1].Hash()
		}

		signed, err := artifacts.NewAuditEvent(priv, event)
		require.NoError(t, err)

		out = append(out, signed)
	}

	return out
}

// demoChainEvents is the three-event history every chain test here starts
// from: a signer initialising, an invitation naming its vault, and a ceremony
// naming both the vault and the account it created.
func demoChainEvents(t *testing.T, signerID uuid.UUID) []artifacts.AuditEvent {
	t.Helper()

	return []artifacts.AuditEvent{
		{
			EventID:         testUUID(t, 0x31),
			SignerID:        signerID,
			Sequence:        0,
			EventType:       artifacts.EventSignerInitialized,
			CreatedAtUnixMs: demoCreatedAtUnixMs,
		},
		{
			EventID:          testUUID(t, 0x32),
			SignerID:         signerID,
			Sequence:         1,
			EventType:        artifacts.EventInvitationReceived,
			EventPayloadHash: auditPayloadHash,
			CreatedAtUnixMs:  demoCreatedAtUnixMs + 1000,
			VaultID:          demoVaultID(),
		},
		{
			EventID:          testUUID(t, 0x33),
			SignerID:         signerID,
			Sequence:         2,
			EventType:        artifacts.EventCeremonySucceeded,
			EventPayloadHash: auditPayloadHash,
			CreatedAtUnixMs:  demoCreatedAtUnixMs + 2000,
			VaultID:          demoVaultID(),
			AccountID:        demoAccountID(),
		},
	}
}

func TestAuditChainVerifies(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)
	chain := linkAndSign(t, priv, demoChainEvents(t, demoOwnerID()))

	require.NoError(t, artifacts.VerifyChain(chain, pub))
	require.NoError(t, artifacts.VerifyChain(nil, pub),
		"a signer that has emitted nothing has nothing to contradict")
}

// TestAuditSubjectIDsAreOptionalAndCovered: both ids may be absent, and
// neither may be rewritten after signing.
func TestAuditSubjectIDsAreOptionalAndCovered(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)
	chain := linkAndSign(t, priv, demoChainEvents(t, demoOwnerID()))

	require.Equal(t, uuid.Nil, chain[0].VaultID)
	require.Equal(t, uuid.Nil, chain[0].AccountID)
	require.NoError(t, chain[0].Verify(pub))

	require.Equal(t, demoVaultID(), chain[1].VaultID)
	require.Equal(t, uuid.Nil, chain[1].AccountID,
		"an invitation is about a vault and no account")

	rewritten := *chain[2]
	rewritten.AccountID = testUUID(t, 0xa9)
	require.ErrorIs(t, rewritten.Verify(pub), artifacts.ErrSignatureInvalid)

	rewritten = *chain[2]
	rewritten.VaultID = testUUID(t, 0xf9)
	require.ErrorIs(t, rewritten.Verify(pub), artifacts.ErrSignatureInvalid)

	// An event that named a vault where the genuine one named none is caught
	// by the same signature: absence is a value here, not a missing field.
	rewritten = *chain[0]
	rewritten.VaultID = demoVaultID()
	require.ErrorIs(t, rewritten.Verify(pub), artifacts.ErrSignatureInvalid)
}

func TestAuditChainRejects(t *testing.T) {
	t.Parallel()

	cases := map[string]func(t *testing.T, priv identity.PrivateKey, signerID uuid.UUID) []*artifacts.AuditEvent{
		"head names a predecessor": func(t *testing.T, priv identity.PrivateKey, id uuid.UUID) []*artifacts.AuditEvent {
			t.Helper()

			events := demoChainEvents(t, id)
			events[0].PreviousEventHash = auditPayloadHash

			return linkAndSign(t, priv, events)
		},
		"gap in the sequence": func(t *testing.T, priv identity.PrivateKey, id uuid.UUID) []*artifacts.AuditEvent {
			t.Helper()

			events := demoChainEvents(t, id)
			events[2].Sequence = 3

			return linkAndSign(t, priv, events)
		},
		"spliced foreign signer": func(t *testing.T, priv identity.PrivateKey, id uuid.UUID) []*artifacts.AuditEvent {
			t.Helper()

			events := demoChainEvents(t, id)
			events[1].SignerID = testUUID(t, 0x0f)

			return linkAndSign(t, priv, events)
		},
		"broken link": func(t *testing.T, priv identity.PrivateKey, id uuid.UUID) []*artifacts.AuditEvent {
			t.Helper()

			chain := linkAndSign(t, priv, demoChainEvents(t, id))
			chain[2].PreviousEventHash = chain[0].Hash()

			return chain
		},
		"nil element": func(t *testing.T, priv identity.PrivateKey, id uuid.UUID) []*artifacts.AuditEvent {
			t.Helper()

			chain := linkAndSign(t, priv, demoChainEvents(t, id))
			chain[1] = nil

			return chain
		},
		"element dropped from the middle": func(t *testing.T, priv identity.PrivateKey, id uuid.UUID) []*artifacts.AuditEvent {
			t.Helper()

			chain := linkAndSign(t, priv, demoChainEvents(t, id))

			return []*artifacts.AuditEvent{chain[0], chain[2]}
		},
	}

	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			pub, priv := testKeypair(t)
			chain := build(t, priv, demoOwnerID())

			require.ErrorIs(t, artifacts.VerifyChain(chain, pub), artifacts.ErrSignatureInvalid)
		})
	}
}

func TestAuditChainRejectsAnotherSignersKey(t *testing.T) {
	t.Parallel()

	_, priv := testKeypair(t)
	other, _ := testKeypair(t)

	chain := linkAndSign(t, priv, demoChainEvents(t, demoOwnerID()))

	require.ErrorIs(t, artifacts.VerifyChain(chain, other), artifacts.ErrSignatureInvalid)
}

// TestNewAuditEventRefusesAPayloadInsteadOfItsHash is the guard behind
// EventPayloadHash's own doc comment: the field is where a secret would enter
// an artifact meant to be shown, so a value that is not a hash is refused at
// mint time as well as on the way back in.
func TestNewAuditEventRefusesAPayloadInsteadOfItsHash(t *testing.T) {
	t.Parallel()

	_, priv := testKeypair(t)

	_, err := artifacts.NewAuditEvent(priv, artifacts.AuditEvent{
		EventID:          testUUID(t, 0x31),
		SignerID:         demoOwnerID(),
		EventType:        artifacts.EventTransactionSigned,
		EventPayloadHash: "to: 0xdead, value: 1 ETH",
		CreatedAtUnixMs:  demoCreatedAtUnixMs,
	})
	require.ErrorIs(t, err, artifacts.ErrInvalid)

	_, err = artifacts.NewAuditEvent(priv, artifacts.AuditEvent{
		EventID:          testUUID(t, 0x31),
		SignerID:         demoOwnerID(),
		EventType:        artifacts.EventTransactionSigned,
		EventPayloadHash: strings.ToUpper(auditPayloadHash[len("sha256:"):]),
		CreatedAtUnixMs:  demoCreatedAtUnixMs,
	})
	require.ErrorIs(t, err, artifacts.ErrInvalid)
}

func TestEventTypesListsEveryDeclaredTypeOnce(t *testing.T) {
	t.Parallel()

	types := artifacts.EventTypes()

	seen := make(map[artifacts.EventType]bool, len(types))
	for _, eventType := range types {
		require.False(t, seen[eventType], "%q is listed twice", eventType)
		seen[eventType] = true
		require.NotEmpty(t, string(eventType))
	}

	require.True(t, slices.Contains(types, artifacts.EventSignerInitialized))
	require.True(t, slices.Contains(types, artifacts.EventTransactionSigned))
}

// auditVectorFile mirrors testdata/vectors/audit_event.json.
type auditVectorFile struct {
	Warning      string          `json:"warning"`
	Note         string          `json:"note"`
	Domain       string          `json:"domain"`
	SeedHex      string          `json:"seed_hex"`
	PublicKeyHex string          `json:"public_key_hex"`
	SignerID     string          `json:"signer_id"`
	Events       []auditVecEvent `json:"events"`
}

type auditVecEvent struct {
	Version           uint64 `json:"version"`
	EventID           string `json:"event_id"`
	SignerID          string `json:"signer_id"`
	Sequence          uint64 `json:"sequence"`
	PreviousEventHash string `json:"previous_event_hash"`
	EventType         string `json:"event_type"`
	EventPayloadHash  string `json:"event_payload_hash"`
	CreatedAtUnixMs   int64  `json:"created_at_unix_ms"`
	VaultID           string `json:"vault_id"`
	AccountID         string `json:"account_id"`
	CanonicalHex      string `json:"canonical_hex"`
	Hash              string `json:"hash"`
	SignatureHex      string `json:"identity_signature_hex"`
}

// parseOptionalUUID reads a vector's optional subject id: the empty string is
// the absent value, which is uuid.Nil.
func parseOptionalUUID(t *testing.T, value string) uuid.UUID {
	t.Helper()

	if value == "" {
		return uuid.Nil
	}

	id, err := uuid.Parse(value)
	require.NoError(t, err)

	return id
}

// TestAuditEventVectorFileReproducesTheChain rebuilds all three recorded
// events from their fields and checks the recorded canonical_hex, hash and
// identity_signature_hex against what this package produces, then runs
// VerifyChain over the rebuilt chain.
func TestAuditEventVectorFileReproducesTheChain(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/audit_event.json")
	require.NoError(t, err)

	var file auditVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))
	require.Equal(t, "VKS_AUDIT_EVENT_V1", file.Domain)
	require.Len(t, file.Events, 3)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, file.SeedHex))
	require.Equal(t, file.PublicKeyHex, hex.EncodeToString(pub))

	rebuilt := make([]*artifacts.AuditEvent, 0, len(file.Events))

	for i, rec := range file.Events {
		require.Equal(t, artifacts.AuditEventVersion, rec.Version)
		require.Equal(t, file.SignerID, rec.SignerID,
			"events[%d] belongs to another signer than the one the file names", i)

		got, err := artifacts.NewAuditEvent(priv, artifacts.AuditEvent{
			EventID:           uuid.MustParse(rec.EventID),
			SignerID:          uuid.MustParse(rec.SignerID),
			Sequence:          rec.Sequence,
			PreviousEventHash: rec.PreviousEventHash,
			EventType:         artifacts.EventType(rec.EventType),
			EventPayloadHash:  rec.EventPayloadHash,
			CreatedAtUnixMs:   rec.CreatedAtUnixMs,
			VaultID:           parseOptionalUUID(t, rec.VaultID),
			AccountID:         parseOptionalUUID(t, rec.AccountID),
		})
		require.NoError(t, err)

		require.Equal(t, rec.CanonicalHex, hex.EncodeToString(got.Canonical()),
			"events[%d] canonical mismatch", i)
		require.Equal(t, rec.Hash, got.Hash(), "events[%d] hash mismatch", i)
		require.Equal(t, rec.SignatureHex, hex.EncodeToString(got.IdentitySignature),
			"events[%d] signature mismatch", i)

		rebuilt = append(rebuilt, got)
	}

	require.NoError(t, artifacts.VerifyChain(rebuilt, pub))
}
