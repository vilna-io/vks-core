package envelope_test

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
)

func TestAttemptEnvelopeBindsProtocolManifestEpochAndAttempt(t *testing.T) {
	t.Parallel()

	_, senderPriv, err := identity.Generate(rand.Reader)
	require.NoError(t, err)
	recipientPub, _, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	header := envelope.Header{
		MessageID:           uuid.MustParse("019d0000-0000-7000-8000-000000000010"),
		AccountID:           uuid.MustParse("019d0000-0000-7000-8000-000000000011"),
		AccountManifestHash: "sha256:" + string(bytes.Repeat([]byte{'a'}, 64)),
		KeyEpoch:            2,
		AttemptID:           uuid.MustParse("019d0000-0000-7000-8000-000000000012"),
		Suite:               protocol.SuiteCBMPCEcdsaMPACv1,
		SenderSignerID:      uuid.MustParse("019d0000-0000-7000-8000-000000000013"),
		RecipientSignerID:   uuid.MustParse("019d0000-0000-7000-8000-000000000014"),
		Round:               1,
		Sequence:            1,
		CreatedAtUnixMs:     1_735_689_600_000,
		ExpiresAtUnixMs:     1_735_689_660_000,
	}

	sealed, err := envelope.Seal(rand.Reader, header, senderPriv, recipientPub, []byte("payload"))
	require.NoError(t, err)
	require.Equal(t, envelope.HeaderVersion, sealed.Header.Version)

	require.Equal(t, protocol.SignerProtocolV2, sealed.Header.ProtocolVersion)

	decoded, err := envelope.DecodeHeader(sealed.Header.Canonical())
	require.NoError(t, err)
	require.Equal(t, sealed.Header.Canonical(), decoded.Canonical())

	// Unsupported layouts must fail before their fields are interpreted.
	foreign := sealed.Header
	foreign.Version = 2
	_, err = envelope.DecodeHeader(foreign.Canonical())
	require.Error(t, err)
	require.ErrorIs(t, err, envelope.ErrUnsupportedVersion)

	// Protocol number 1 is refused on decode and on Open.
	legacy := sealed.Header
	legacy.ProtocolVersion = protocol.SignerProtocolV1 //nolint:staticcheck // proves the refused protocol is refused
	_, err = envelope.DecodeHeader(legacy.Canonical())
	require.ErrorIs(t, err, envelope.ErrUnsupportedVersion)

	sealedLegacy := *sealed
	sealedLegacy.Header = legacy
	_, err = envelope.Open(&sealedLegacy, nil, nil)
	require.ErrorIs(t, err, envelope.ErrUnsupportedVersion)
}
