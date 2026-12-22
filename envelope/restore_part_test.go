package envelope_test

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
)

// restoreFixture is a sender identity key pair, a recipient encryption key
// pair and a header, shared by both envelope kinds.
type restoreFixture struct {
	header        envelope.Header
	senderPub     identity.PublicKey
	senderPriv    identity.PrivateKey
	recipientPub  envelope.EncryptionPublicKey
	recipientPriv envelope.EncryptionPrivateKey
}

func newRestoreFixture(t *testing.T) restoreFixture {
	t.Helper()

	senderPub, senderPriv, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	recipientPub, recipientPriv, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	header := demoHeader(t)
	header.Round = 0
	header.Sequence = 0

	return restoreFixture{
		header: header, senderPub: senderPub, senderPriv: senderPriv,
		recipientPub: recipientPub, recipientPriv: recipientPriv,
	}
}

func TestRestorePartRoundTrip(t *testing.T) {
	t.Parallel()

	fixture := newRestoreFixture(t)

	env, err := envelope.SealRestorePart(
		rand.Reader,
		fixture.header,
		fixture.senderPriv,
		fixture.recipientPub,
		[]byte("part"),
	)
	require.NoError(t, err)
	require.Equal(t, envelope.HeaderVersion, env.Header.Version)

	got, err := envelope.OpenRestorePart(env, fixture.senderPub, fixture.recipientPriv)
	require.NoError(t, err)
	require.True(t, bytes.Equal([]byte("part"), got))
}

// TestOpenRefusesARestorePartEnvelope: a restore part relayed into a
// session of round messages does not open there, even with the right keys.
func TestOpenRefusesARestorePartEnvelope(t *testing.T) {
	t.Parallel()

	fixture := newRestoreFixture(t)

	env, err := envelope.SealRestorePart(
		rand.Reader,
		fixture.header,
		fixture.senderPriv,
		fixture.recipientPub,
		[]byte("part"),
	)
	require.NoError(t, err)

	_, err = envelope.Open(env, fixture.senderPub, fixture.recipientPriv)
	require.ErrorIs(t, err, envelope.ErrSignatureInvalid)
}

// TestOpenRestorePartRefusesAnMPCEnvelope: a round message with the same
// header is not accepted as a restore part.
func TestOpenRestorePartRefusesAnMPCEnvelope(t *testing.T) {
	t.Parallel()

	fixture := newRestoreFixture(t)

	env, err := envelope.Seal(rand.Reader, fixture.header, fixture.senderPriv, fixture.recipientPub, []byte("round"))
	require.NoError(t, err)

	_, err = envelope.OpenRestorePart(env, fixture.senderPub, fixture.recipientPriv)
	require.ErrorIs(t, err, envelope.ErrSignatureInvalid)
}

func TestOpenRestorePartRejects(t *testing.T) {
	t.Parallel()

	fixture := newRestoreFixture(t)

	otherSender, _, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	_, otherRecipient, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	seal := func() *envelope.Envelope {
		env, sealErr := envelope.SealRestorePart(
			rand.Reader,
			fixture.header,
			fixture.senderPriv,
			fixture.recipientPub,
			[]byte("part"),
		)
		require.NoError(t, sealErr)

		return env
	}

	_, err = envelope.OpenRestorePart(seal(), otherSender, fixture.recipientPriv)
	require.ErrorIs(t, err, envelope.ErrSignatureInvalid, "another sender")

	_, err = envelope.OpenRestorePart(seal(), fixture.senderPub, otherRecipient)
	require.ErrorIs(t, err, envelope.ErrDecryptionFailed, "another recipient key")

	tampered := seal()
	tampered.Header.AttemptID[0] ^= 0xFF
	_, err = envelope.OpenRestorePart(tampered, fixture.senderPub, fixture.recipientPriv)
	require.ErrorIs(t, err, envelope.ErrSignatureInvalid, "tampered header")

	tampered = seal()
	tampered.Header.Version++
	_, err = envelope.OpenRestorePart(tampered, fixture.senderPub, fixture.recipientPriv)
	require.ErrorIs(t, err, envelope.ErrUnsupportedVersion, "unknown header layout")

	_, err = envelope.OpenRestorePart(nil, fixture.senderPub, fixture.recipientPriv)
	require.ErrorIs(t, err, envelope.ErrMalformed, "no envelope")

	_, err = envelope.Open(nil, fixture.senderPub, fixture.recipientPriv)
	require.ErrorIs(t, err, envelope.ErrMalformed, "no envelope, round message")

	_, err = envelope.SealRestorePart(rand.Reader, fixture.header, fixture.senderPriv, fixture.recipientPub,
		make([]byte, envelope.MaxPlaintextSize+1))
	require.ErrorIs(t, err, envelope.ErrMalformed, "oversized plaintext")

	_, err = envelope.SealRestorePart(
		rand.Reader,
		fixture.header,
		fixture.senderPriv,
		envelope.EncryptionPublicKey{1},
		nil,
	)
	require.ErrorIs(t, err, envelope.ErrMalformed, "malformed recipient key")
}

// TestOpenRestorePartRejectsHeaderTampering: every header field, and the
// encapsulation and ciphertext, is bound by the restore-part signature.
func TestOpenRestorePartRejectsHeaderTampering(t *testing.T) {
	t.Parallel()

	cases := map[string]func(env *envelope.Envelope){
		"message id":    func(env *envelope.Envelope) { env.Header.MessageID[0] ^= 0xFF },
		"account":       func(env *envelope.Envelope) { env.Header.AccountID[0] ^= 0xFF },
		"manifest":      func(env *envelope.Envelope) { env.Header.AccountManifestHash = "sha256:00" },
		"key epoch":     func(env *envelope.Envelope) { env.Header.KeyEpoch++ },
		"attempt":       func(env *envelope.Envelope) { env.Header.AttemptID[0] ^= 0xFF },
		"suite":         func(env *envelope.Envelope) { env.Header.Suite = "other" },
		"sender":        func(env *envelope.Envelope) { env.Header.SenderSignerID[0] ^= 0xFF },
		"recipient":     func(env *envelope.Envelope) { env.Header.RecipientSignerID[0] ^= 0xFF },
		"round":         func(env *envelope.Envelope) { env.Header.Round++ },
		"sequence":      func(env *envelope.Envelope) { env.Header.Sequence++ },
		"created at":    func(env *envelope.Envelope) { env.Header.CreatedAtUnixMs++ },
		"expiry":        func(env *envelope.Envelope) { env.Header.ExpiresAtUnixMs++ },
		"encapsulation": func(env *envelope.Envelope) { env.Encapsulation[0] ^= 0xFF },
		"ciphertext":    func(env *envelope.Envelope) { env.Ciphertext[0] ^= 0xFF },
	}

	for name, mutate := range cases {
		fixture := newRestoreFixture(t)

		env, err := envelope.SealRestorePart(rand.Reader, fixture.header, fixture.senderPriv, fixture.recipientPub,
			[]byte("part"))
		require.NoError(t, err)

		mutate(env)

		_, err = envelope.OpenRestorePart(env, fixture.senderPub, fixture.recipientPriv)
		require.ErrorIs(t, err, envelope.ErrSignatureInvalid, name)
	}
}
