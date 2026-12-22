package envelope

import (
	"crypto/rand"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
)

// internalFixture is what the internal tests seal with.
type internalFixture struct {
	header        Header
	senderPub     identity.PublicKey
	senderPriv    identity.PrivateKey
	recipientPub  EncryptionPublicKey
	recipientPriv EncryptionPrivateKey
}

func newInternalFixture(t *testing.T) internalFixture {
	t.Helper()

	senderPub, senderPriv, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	recipientPub, recipientPriv, err := GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	return internalFixture{
		header: Header{
			Version:             HeaderVersion,
			ProtocolVersion:     protocol.SignerProtocolV2,
			MessageID:           uuid.Must(uuid.NewV7()),
			AccountID:           uuid.Must(uuid.NewV7()),
			AccountManifestHash: canonical.HashString(canonical.DomainAccountManifest, []byte("manifest")),
			KeyEpoch:            1,
			AttemptID:           uuid.Must(uuid.NewV7()),
			Suite:               protocol.SuiteCBMPCEcdsaMPACv1,
			SenderSignerID:      uuid.Must(uuid.NewV7()),
			RecipientSignerID:   uuid.Must(uuid.NewV7()),
			Round:               0,
			Sequence:            0,
			CreatedAtUnixMs:     1_735_689_600_000,
			ExpiresAtUnixMs:     1_735_689_660_000,
		},
		senderPub: senderPub, senderPriv: senderPriv, recipientPub: recipientPub, recipientPriv: recipientPriv,
	}
}

// sealWith seals under an arbitrary pairing of signature domain and HPKE
// info, which no exported function produces.
func sealWith(t *testing.T, f internalFixture, k kind) *Envelope {
	t.Helper()

	env, err := sealKind(f.header, f.senderPriv, f.recipientPub, []byte("part"), k)
	require.NoError(t, err)

	return env
}

// TestOpenRestorePartRefusesMPCInfoEvenUnderARestoreSignature shows that
// the HPKE info is a second, independent guard: a ciphertext made for a
// round message does not decrypt as a restore part even when its signature
// is under the restore-part domain.
func TestOpenRestorePartRefusesMPCInfoEvenUnderARestoreSignature(t *testing.T) {
	t.Parallel()

	f := newInternalFixture(t)
	env := sealWith(t, f, kind{signDomain: canonical.DomainRestorePartEnvelope, info: mpcInfo})

	_, err := OpenRestorePart(env, f.senderPub, f.recipientPriv)
	require.ErrorIs(t, err, ErrDecryptionFailed)
}

// TestOpenRefusesRestoreInfoEvenUnderAnMPCSignature is the converse: a
// restore-part ciphertext does not decrypt as a round message even under
// the round-message signature domain.
func TestOpenRefusesRestoreInfoEvenUnderAnMPCSignature(t *testing.T) {
	t.Parallel()

	f := newInternalFixture(t)
	env := sealWith(t, f, kind{signDomain: canonical.DomainRelayEnvelope, info: restorePartInfo})

	_, err := Open(env, f.senderPub, f.recipientPriv)
	require.ErrorIs(t, err, ErrDecryptionFailed)
}

// TestRestorePartInfoIsTheDomainThenTheHeader pins the HPKE info of a
// restore part: the restore-part domain followed by the header's canonical
// encoding, each as its own field.
func TestRestorePartInfoIsTheDomainThenTheHeader(t *testing.T) {
	t.Parallel()

	header := newInternalFixture(t).header.Canonical()
	want := canonical.New().String("VKS_RESTORE_PART_ENVELOPE_V1").Nested(header).Finish()

	require.Equal(t, want, restorePartInfo(header))
	require.Equal(t, header, mpcInfo(header))
}
