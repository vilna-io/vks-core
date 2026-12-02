package envelope_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
)

// chachaTagSize is the ChaCha20-Poly1305 authentication tag length (RFC
// 8439 §2.8), used to check a recorded ciphertext's length against the
// plaintext it carries.
const chachaTagSize = 16

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err,
		"test fixture: invalid hex %q: %v", s, err)

	return b
}

// demoHeader builds a well-formed Header every test in this file starts
// from: a fresh set of UUIDv7s, a plausible manifest hash and a round/attempt
// pair that could belong to a real DKG round.
func demoHeader(t *testing.T) envelope.Header {
	t.Helper()

	return envelope.Header{
		Version:             envelope.HeaderVersion,
		ProtocolVersion:     protocol.SignerProtocolV1,
		MessageID:           uuid.Must(uuid.NewV7()),
		AccountID:           uuid.Must(uuid.NewV7()),
		AccountManifestHash: canonical.HashString(canonical.DomainAccountManifest, []byte("demo account manifest")),
		KeyEpoch:            1,
		AttemptID:           uuid.Must(uuid.NewV7()),
		Suite:               protocol.SuiteCBMPCEcdsaMPACv1,
		SenderSignerID:      uuid.Must(uuid.NewV7()),
		RecipientSignerID:   uuid.Must(uuid.NewV7()),
		Round:               1,
		Sequence:            1,
		CreatedAtUnixMs:     1_735_689_600_000,
		ExpiresAtUnixMs:     1_735_689_660_000,
	}
}

// sealedFixture is everything sealedEnvelope produces: a fresh, valid
// Envelope, the sender identity public key and recipient encryption private
// key needed to Open it, and the plaintext it carries.
type sealedFixture struct {
	Envelope      *envelope.Envelope
	SenderPub     identity.PublicKey
	RecipientPriv envelope.EncryptionPrivateKey
	Plaintext     []byte
}

// sealedEnvelope builds and seals a fresh, valid Envelope: a new sender
// identity key pair, a new recipient encryption key pair, a demoHeader and a
// fixed plaintext. Callers that need to mutate the envelope before Open can
// do so on the returned Envelope directly.
func sealedEnvelope(t *testing.T) sealedFixture {
	t.Helper()

	senderPub, senderPriv, err := identity.Generate(rand.Reader)
	require.NoError(t, err,
		"identity.Generate: %v", err)

	recipPub, recipPriv, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err,
		"envelope.GenerateEncryptionKey: %v", err)

	plaintext := []byte("round 2 message payload, not that it matters here")

	sealed, err := envelope.Seal(rand.Reader, demoHeader(t), senderPriv, recipPub, plaintext)
	require.NoError(t, err,
		"envelope.Seal: %v", err)

	return sealedFixture{
		Envelope:      sealed,
		SenderPub:     senderPub,
		RecipientPriv: recipPriv,
		Plaintext:     plaintext,
	}
}

// TestEncryptionPrivateKeyNeverLeaksItsBytes is Important 4 of the final fix
// wave: a named []byte cannot opt out of fmt or encoding/json by declining
// to implement their interfaces -- it is precisely the absence of a String
// method that makes %v print the raw bytes, and encoding/json base64-encodes
// an unadorned []byte with no error at all. EncryptionPrivateKey now
// implements String, GoString and MarshalJSON on purpose, safely, the same
// way identity.PrivateKey does, to hold the property this package's own doc
// comment claims.
func TestEncryptionPrivateKeyNeverLeaksItsBytes(t *testing.T) {
	t.Parallel()

	_, priv, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	const want = "envelope.EncryptionPrivateKey(redacted)"
	for _, format := range []string{"%v", "%s", "%#v"} {
		got := fmt.Sprintf(format, priv)
		require.Equal(t, want, got,
			"fmt.Sprintf(%q, priv) = %q, want the fixed redaction %q, not the key's bytes",
			format, got, want)
	}

	_, err = json.Marshal(priv)
	require.Error(t, err,
		"json.Marshal(priv) succeeded; an EncryptionPrivateKey must never serialise")

	type wrapper struct {
		Name string                        `json:"name"`
		Key  envelope.EncryptionPrivateKey `json:"key"`
	}
	_, err = json.Marshal(wrapper{Name: "owner", Key: priv})
	require.Error(t, err,
		"json.Marshal of a struct embedding EncryptionPrivateKey succeeded; the key must never serialise")
}

func TestSealOpenRoundTrip(t *testing.T) {
	t.Parallel()

	fixture := sealedEnvelope(t)

	got, err := envelope.Open(fixture.Envelope, fixture.SenderPub, fixture.RecipientPriv)
	require.NoError(t, err,
		"Open: %v", err)
	require.True(t, bytes.Equal(got, fixture.Plaintext),
		"plaintext mismatch\n got  %x\n want %x", got, fixture.Plaintext)
}

// TestSealRejectsOversizedPlaintext checks Seal's own courtesy enforcement of
// MaxPlaintextSize: a plaintext one byte over the limit must be rejected
// with INVALID_ARGUMENT before Seal does any encryption work.
func TestSealRejectsOversizedPlaintext(t *testing.T) {
	t.Parallel()

	_, senderPriv, err := identity.Generate(rand.Reader)
	require.NoError(t, err,
		"identity.Generate: %v", err)

	recipPub, _, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err,
		"envelope.GenerateEncryptionKey: %v", err)

	oversized := make([]byte, envelope.MaxPlaintextSize+1)

	_, err = envelope.Seal(rand.Reader, demoHeader(t), senderPriv, recipPub, oversized)
	require.Error(t, err,
		"Seal succeeded with a plaintext one byte over MaxPlaintextSize")

	require.ErrorIs(t, err, envelope.ErrMalformed)
}

// Mutating any authenticated header field must invalidate the signature.
func TestOpenRejectsHeaderTampering(t *testing.T) {
	t.Parallel()

	cases := map[string]func(env *envelope.Envelope){
		"version changed":      func(env *envelope.Envelope) { env.Header.Version++ },
		"protocol changed":     func(env *envelope.Envelope) { env.Header.ProtocolVersion++ },
		"message id swapped":   func(env *envelope.Envelope) { env.Header.MessageID = uuid.Must(uuid.NewV7()) },
		"attempt swapped":      func(env *envelope.Envelope) { env.Header.AttemptID = uuid.Must(uuid.NewV7()) },
		"account swapped":      func(env *envelope.Envelope) { env.Header.AccountID = uuid.Must(uuid.NewV7()) },
		"manifest swapped":     func(env *envelope.Envelope) { env.Header.AccountManifestHash = "sha256:00" },
		"key epoch changed":    func(env *envelope.Envelope) { env.Header.KeyEpoch++ },
		"suite changed":        func(env *envelope.Envelope) { env.Header.Suite = protocol.SuiteCBMPCEddsaMPACv1 },
		"recipient swapped":    func(env *envelope.Envelope) { env.Header.RecipientSignerID = uuid.Must(uuid.NewV7()) },
		"sender swapped":       func(env *envelope.Envelope) { env.Header.SenderSignerID = uuid.Must(uuid.NewV7()) },
		"round changed":        func(env *envelope.Envelope) { env.Header.Round++ },
		"sequence changed":     func(env *envelope.Envelope) { env.Header.Sequence++ },
		"created at changed":   func(env *envelope.Envelope) { env.Header.CreatedAtUnixMs++ },
		"expiry extended":      func(env *envelope.Envelope) { env.Header.ExpiresAtUnixMs += 3_600_000 },
		"ciphertext edited":    func(env *envelope.Envelope) { env.Ciphertext[0] ^= 0xFF },
		"encapsulation edited": func(env *envelope.Envelope) { env.Encapsulation[0] ^= 0xFF },
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fixture := sealedEnvelope(t)
			mutate(fixture.Envelope)

			_, err := envelope.Open(fixture.Envelope, fixture.SenderPub, fixture.RecipientPriv)
			require.Error(t, err,
				"%s: Open succeeded on a tampered envelope", name)

			require.True(t,
				errors.Is(err, envelope.ErrDecryptionFailed) ||
					errors.Is(err, envelope.ErrSignatureInvalid) ||
					errors.Is(err, envelope.ErrUnsupportedVersion),
				"%s: unexpected error %v", name, err)
		})
	}
}

// The recipient's key must not open an envelope addressed to someone else.
func TestOpenRejectsWrongRecipient(t *testing.T) {
	t.Parallel()

	fixture := sealedEnvelope(t)

	_, wrongPriv, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err,
		"envelope.GenerateEncryptionKey: %v", err)

	_, err = envelope.Open(fixture.Envelope, fixture.SenderPub, wrongPriv)
	require.Error(t, err,
		"Open succeeded with the wrong recipient key")

	require.ErrorIs(t, err, envelope.ErrDecryptionFailed)
}

// HPKE base mode does not authenticate senders: anyone can encrypt to a public
// key. Open must verify the signature against the caller's trusted sender key.
func TestOpenRejectsWrongSenderIdentity(t *testing.T) {
	t.Parallel()

	fixture := sealedEnvelope(t)

	otherPub, _, err := identity.Generate(rand.Reader)
	require.NoError(t, err,
		"identity.Generate: %v", err)

	_, err = envelope.Open(fixture.Envelope, otherPub, fixture.RecipientPriv)
	require.Error(t, err,
		"Open succeeded with a sender identity key that never signed the envelope")

	require.ErrorIs(t, err, envelope.ErrSignatureInvalid)
}

// TestOpenRejectsHubSubstitutedBody proves what ADR-002's "Base mode + signature" section
// claims is the entire reason base mode plus a signature was chosen over HPKE's own
// authenticated mode: an untrusted hub that swaps Encapsulation and Ciphertext for its own
// -- carrying an arbitrary payload -- while keeping the real sender's Header and
// SenderSignature, must not have that accepted as genuine.
//
// This is forgery by substitution, not by editing. HPKE's aad/info binding (both equal to
// Header.Canonical()) does not touch it: the hub's own (enc', ct') is internally consistent
// under the same header, decrypts cleanly under the real recipient key, and just isn't what
// the sender actually sealed. Building it costs the hub nothing it doesn't already have --
// only the recipient's public key, which is public (it travels in the manifest so any signer
// can encrypt to any other). The hub never needs the sender's private key. Only the outer
// signature over (hdr, enc, ct) together can tell a substituted body from a genuine one, and
// only because it binds all three together as a single value the hub cannot recompute.
func TestOpenRejectsHubSubstitutedBody(t *testing.T) {
	t.Parallel()

	senderPub, senderPriv, err := identity.Generate(rand.Reader)
	require.NoError(t, err,
		"identity.Generate (sender): %v", err)

	recipPub, recipPriv, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err,
		"envelope.GenerateEncryptionKey: %v", err)

	hdr := demoHeader(t)

	genuine, err := envelope.Seal(rand.Reader, hdr, senderPriv, recipPub, []byte("genuine share"))
	require.NoError(t, err,
		"envelope.Seal (genuine): %v", err)

	// The hub needs no key it does not already have to build a fully valid envelope of its
	// own, for the same header and the same (public) recipient key: any identity key will
	// do, and it can generate one itself.
	_, hubPriv, err := identity.Generate(rand.Reader)
	require.NoError(t, err,
		"identity.Generate (hub): %v", err)

	hubMade, err := envelope.Seal(rand.Reader, hdr, hubPriv, recipPub, []byte("HUB-FORGED PAYLOAD"))
	require.NoError(t, err,
		"envelope.Seal (hub-forged): %v", err)

	spliced := &envelope.Envelope{
		Header:          genuine.Header,
		Encapsulation:   hubMade.Encapsulation,
		Ciphertext:      hubMade.Ciphertext,
		SenderSignature: genuine.SenderSignature,
	}

	_, err = envelope.Open(spliced, senderPub, recipPriv)
	require.Error(t, err,
		"Open accepted a hub-substituted body under the genuine sender's header and signature")

	require.ErrorIs(t, err, envelope.ErrSignatureInvalid)
}

// Corrupt both signature and recipient key. The returned error must identify
// signature verification, proving that decryption was not attempted first.
func TestOpenVerifiesSignatureBeforeDecrypting(t *testing.T) {
	t.Parallel()

	fixture := sealedEnvelope(t)
	fixture.Envelope.SenderSignature[0] ^= 0xFF // corrupt the signature; leave the ciphertext alone

	_, wrongPriv, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err,
		"envelope.GenerateEncryptionKey: %v", err)

	// Decryption would fail too, if Open tried it -- see the doc comment above.
	_, err = envelope.Open(fixture.Envelope, fixture.SenderPub, wrongPriv)
	require.Error(t, err,
		"Open succeeded with a corrupted signature and the wrong recipient key")

	require.ErrorIs(t, err, envelope.ErrSignatureInvalid,
		"Open must check the signature before it attempts to decrypt")
}

func TestDecodeHeaderRoundTrips(t *testing.T) {
	t.Parallel()

	want := demoHeader(t)

	got, err := envelope.DecodeHeader(want.Canonical())
	require.NoError(t, err,
		"DecodeHeader: %v", err)
	require.Equal(t, want, got,
		"DecodeHeader(header.Canonical()) =\n %+v\nwant\n %+v", got, want)
}

// Malformed untrusted header bytes must return ErrMalformed, not panic or decode.
func TestDecodeHeaderRejectsMalformedBytes(t *testing.T) {
	t.Parallel()

	valid := demoHeader(t).Canonical()

	cases := map[string][]byte{
		"empty":                               {},
		"truncated mid-first-field":           valid[:2],
		"trailing garbage byte":               append(append([]byte{}, valid...), 0xFF),
		"garbage, not canonical bytes at all": []byte("not a canonical envelope header"),
	}

	for name, malformed := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := envelope.DecodeHeader(malformed)
			require.Error(t, err,
				"%s: DecodeHeader succeeded on malformed bytes", name)

			require.ErrorIs(t, err, envelope.ErrMalformed, "case %s", name)
		})
	}
}

type envelopeVectorFile struct {
	SenderIdentity      envelopeVectorKey     `json:"sender_identity"`
	RecipientEncryption envelopeVectorKey     `json:"recipient_encryption"`
	Header              envelopeVectorHeader  `json:"header"`
	HeaderCanonicalHex  string                `json:"header_canonical_hex"`
	PlaintextHex        string                `json:"plaintext_hex"`
	SampleEnvelope      envelopeVectorSampled `json:"sample_envelope"`
}

type envelopeVectorKey struct {
	SeedHex      string `json:"seed_hex"`
	PublicKeyHex string `json:"public_key_hex"`
	Fingerprint  string `json:"fingerprint"`
}

type envelopeVectorHeader struct {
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

type envelopeVectorSampled struct {
	EncapsulationHex   string `json:"encapsulation_hex"`
	EncapsulationLen   int    `json:"encapsulation_len"`
	CiphertextHex      string `json:"ciphertext_hex"`
	CiphertextLen      int    `json:"ciphertext_len"`
	SenderSignatureHex string `json:"sender_signature_hex"`
	SenderSignatureLen int    `json:"sender_signature_len"`
}

// headerFromVector builds a Header from the vector file's recorded fields.
func headerFromVector(t *testing.T, v envelopeVectorFile) envelope.Header {
	t.Helper()

	return envelope.Header{
		Version:             v.Header.Version,
		ProtocolVersion:     protocol.SignerProtocolVersion(v.Header.ProtocolVersion),
		MessageID:           uuid.MustParse(v.Header.MessageID),
		AccountID:           uuid.MustParse(v.Header.AccountID),
		AccountManifestHash: v.Header.AccountManifestHash,
		KeyEpoch:            v.Header.KeyEpoch,
		AttemptID:           uuid.MustParse(v.Header.AttemptID),
		Suite:               protocol.Suite(v.Header.Suite),
		SenderSignerID:      uuid.MustParse(v.Header.SenderSignerID),
		RecipientSignerID:   uuid.MustParse(v.Header.RecipientSignerID),
		Round:               v.Header.Round,
		Sequence:            v.Header.Sequence,
		CreatedAtUnixMs:     v.Header.CreatedAtUnixMs,
		ExpiresAtUnixMs:     v.Header.ExpiresAtUnixMs,
	}
}

// TestVectorFileReproducesTheEncoding reads testdata/vectors/envelope.json.
// Everything up to sample_envelope is re-derived from its recorded seeds and
// fields and checked byte for byte against the recorded values, the same
// discipline every other vector file in this module follows.
//
// sample_envelope cannot be checked that way: crypto/hpke draws its
// ephemeral KEM key pair from an internal source with no public hook to seed
// it (see the vector file's own note, this package's Seal doc comment and
// docs/adr/002-e2e-encryption.md), so Encapsulation, Ciphertext and
// SenderSignature differ on every Seal call and cannot be pinned as an
// expected constant. Instead this test decodes the recorded sample straight
// into a real Envelope and calls Open on it with the recorded keys: that
// only succeeds if every recorded byte is exactly what a real Seal call
// produced for this header and these keys, so it is still a genuine check on
// the recorded data, not merely a comment. Without this test the vector file
// would be exactly that: a comment nobody checks, not a check.
func TestVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/envelope.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file envelopeVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)

	senderSeed := mustDecodeHex(t, file.SenderIdentity.SeedHex)

	senderPub, _, err := identity.Generate(bytes.NewReader(senderSeed))
	require.NoError(t, err,
		"identity.Generate: %v", err)
	require.Equal(t, file.SenderIdentity.PublicKeyHex, hex.EncodeToString(senderPub),

		"sender public key mismatch\n got  %s\n want %s",
		hex.EncodeToString(senderPub),
		file.SenderIdentity.PublicKeyHex)
	require.Equal(t, file.SenderIdentity.Fingerprint, string(senderPub.Fingerprint()),

		"sender fingerprint mismatch\n got  %s\n want %s",
		senderPub.Fingerprint(),
		file.SenderIdentity.Fingerprint)

	recipSeed := mustDecodeHex(t, file.RecipientEncryption.SeedHex)

	recipPub, recipPriv, err := envelope.GenerateEncryptionKey(bytes.NewReader(recipSeed))
	require.NoError(t, err,
		"envelope.GenerateEncryptionKey: %v", err)
	require.Equal(t, file.RecipientEncryption.PublicKeyHex, hex.EncodeToString(recipPub),

		"recipient public key mismatch\n got  %s\n want %s",
		hex.EncodeToString(recipPub),
		file.RecipientEncryption.PublicKeyHex)
	require.Equal(t, file.RecipientEncryption.Fingerprint, string(recipPub.Fingerprint()),

		"recipient fingerprint mismatch\n got  %s\n want %s",
		recipPub.Fingerprint(),
		file.RecipientEncryption.Fingerprint)

	header := headerFromVector(t, file)

	gotCanonical := header.Canonical()
	require.Equal(t, file.HeaderCanonicalHex, hex.EncodeToString(gotCanonical),

		"header canonical mismatch\n got  %s\n want %s",
		hex.EncodeToString(gotCanonical),
		file.HeaderCanonicalHex)

	plaintext := mustDecodeHex(t, file.PlaintextHex)

	encapsulation := mustDecodeHex(t, file.SampleEnvelope.EncapsulationHex)
	require.Len(t, encapsulation, file.SampleEnvelope.EncapsulationLen,
		"recorded encapsulation_len %d does not match decoded encapsulation_hex length %d",
		file.SampleEnvelope.EncapsulationLen, len(encapsulation))

	ciphertext := mustDecodeHex(t, file.SampleEnvelope.CiphertextHex)
	require.Len(t, ciphertext, file.SampleEnvelope.CiphertextLen,
		"recorded ciphertext_len %d does not match decoded ciphertext_hex length %d",
		file.SampleEnvelope.CiphertextLen, len(ciphertext))
	require.Len(t, ciphertext, len(plaintext)+chachaTagSize,
		"ciphertext length %d, want plaintext length %d + %d-byte AEAD tag",
		len(ciphertext), len(plaintext), chachaTagSize)

	signature := mustDecodeHex(t, file.SampleEnvelope.SenderSignatureHex)
	require.Len(t, signature, file.SampleEnvelope.SenderSignatureLen,
		"recorded sender_signature_len %d does not match decoded sender_signature_hex length %d",
		file.SampleEnvelope.SenderSignatureLen, len(signature))
	require.Len(t, signature, ed25519.SignatureSize,
		"signature length %d, want %d (Ed25519)", len(signature), ed25519.SignatureSize)

	sampleEnvelope := &envelope.Envelope{
		Header:          header,
		Encapsulation:   encapsulation,
		Ciphertext:      ciphertext,
		SenderSignature: signature,
	}

	got, err := envelope.Open(sampleEnvelope, senderPub, recipPriv)
	require.NoError(t, err,
		"Open on the recorded sample envelope: %v", err)
	require.True(t, bytes.Equal(got, plaintext),
		"recorded sample envelope decrypted to\n got  %x\n want %x", got, plaintext)
}
