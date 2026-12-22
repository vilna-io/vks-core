package artifacts_test

import (
	"net"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
)

func TestValidateSeat(t *testing.T) {
	t.Parallel()

	id := uuid.MustParse("019d0000-0000-7000-8000-0000000000c1")
	for _, ok := range []string{artifacts.NewSeat(id), artifacts.PartyName(id)} {
		require.NoError(t, artifacts.ValidateSeat(ok), ok)
	}

	for _, bad := range []string{
		"", "party1", "127.0.0.1:8080", "urn:vks:seat:abc",
		"urn:vks:seat:" + strings.ToUpper(id.String()), "urn:vks:seat:" + uuid.Nil.String(),
		"urn:vks:other:" + id.String(), artifacts.NewSeat(id) + " ",
		"urn:vks:seat:{" + id.String() + "}", "urn:vks:seat:" + strings.ReplaceAll(id.String(), "-", ""),
		"urn:vks:seat:urn:uuid:" + id.String(),
	} {
		require.ErrorIs(t, artifacts.ValidateSeat(bad), artifacts.ErrInvalid, bad)
	}
}

func TestSeatsNeverTakeAForbiddenLibraryNameForm(t *testing.T) {
	t.Parallel()

	for range 1000 {
		seat := artifacts.NewSeat(uuid.New())
		require.NoError(t, artifacts.ValidateSeat(seat))
		require.NotRegexp(t, `^party[0-9]+$`, seat)
		require.Nil(t, net.ParseIP(seat), "a seat is never an address")

		_, _, err := net.SplitHostPort(seat)
		require.Error(t, err, "a seat is never host:port")
	}
}

func TestSeatOfDerivesFormat1AndReadsFormat2(t *testing.T) {
	t.Parallel()

	s, ok := demoVault().SeatOf(demoOwnerID())
	require.True(t, ok)
	require.Equal(t, artifacts.PartyName(demoOwnerID()), s)

	s, ok = demoVaultV2().SeatOf(demoOwnerID())
	require.True(t, ok)
	require.Equal(t, demoSeat(1), s)

	_, ok = demoVaultV2().SeatOf(testUUID(t, 0x99))
	require.False(t, ok)

	p, ok := demoVaultV2().HolderOf(demoSeat(2))
	require.True(t, ok)
	require.Equal(t, demoLimitsID(), p.SignerID)

	p, ok = demoVault().HolderOf(artifacts.PartyName(demoLimitsID())) // format 1: derived seat
	require.True(t, ok)
	require.Equal(t, demoVault().Participants[1], p)

	_, ok = demoVault().HolderOf(demoSeat(2)) // a stored-style seat never matches a format-1 vault
	require.False(t, ok)

	// A derived name never matches a format-2 vault whose seats are seat names.
	_, ok = demoVaultV2().HolderOf(artifacts.PartyName(demoLimitsID()))
	require.False(t, ok)
}

// TestSeatOfRefusesAnUnsupportedLayout keeps a layout this package does not
// know from being read as either known one.
func TestSeatOfRefusesAnUnsupportedLayout(t *testing.T) {
	t.Parallel()

	vault := demoVaultV2()
	vault.Version = 3

	_, ok := vault.SeatOf(demoOwnerID())
	require.False(t, ok)

	_, ok = vault.HolderOf(demoSeat(1))
	require.False(t, ok)
}
