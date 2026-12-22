package artifacts_test

import (
	"net"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/accessrule"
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

func TestSeatRuleTranslatesSignerIDsToSeats(t *testing.T) {
	t.Parallel()

	r, err := demoVaultV2().SeatRule()
	require.NoError(t, err)
	require.Equal(t, []string{demoSeat(1)}, r.Required)
	require.Equal(t, []string{demoSeat(2), demoSeat(3)}, r.Optional) // sorted
	require.Equal(t, 1, r.Threshold)

	r1, err := demoVault().SeatRule()
	require.NoError(t, err)
	require.Equal(t, []string{artifacts.PartyName(demoOwnerID())}, r1.Required)
	require.Equal(t, []string{artifacts.PartyName(demoLimitsID()), artifacts.PartyName(demoManagerID())}, r1.Optional)
}

// TestSeatRuleSortsSeatsByteWise keeps the seat lists independent of the
// order of the signer ids holding them.
func TestSeatRuleSortsSeatsByteWise(t *testing.T) {
	t.Parallel()

	vault := demoVaultV2()
	vault.Participants[1].Seat, vault.Participants[2].Seat = demoSeat(3), demoSeat(2)

	r, err := vault.SeatRule()
	require.NoError(t, err)
	require.Equal(t, []string{demoSeat(2), demoSeat(3)}, r.Optional)
}

func TestSeatRuleRefusesAManifestWithoutABijection(t *testing.T) {
	t.Parallel()

	cases := map[string]func(*artifacts.VaultManifest){
		"two participants on one seat": func(m *artifacts.VaultManifest) {
			m.Participants[1].Seat = m.Participants[2].Seat
		},
		"a participant without a seat": func(m *artifacts.VaultManifest) { m.Participants[1].Seat = "" },
		"a signer listed twice": func(m *artifacts.VaultManifest) {
			m.Participants = append(m.Participants, m.Participants[0])
		},
		"a rule naming a non-participant": func(m *artifacts.VaultManifest) {
			m.AccessRule.Optional = []uuid.UUID{demoLimitsID(), testUUID(t, 0x99)}
		},
		"a rule naming a participant twice": func(m *artifacts.VaultManifest) {
			m.AccessRule.Optional = []uuid.UUID{demoOwnerID(), demoManagerID()}
		},
	}

	for name, mutate := range cases {
		vault := demoVaultV2()
		vault.Participants = append([]artifacts.Participant(nil), vault.Participants...)
		mutate(&vault)

		_, err := vault.SeatRule()
		require.ErrorIs(t, err, artifacts.ErrInvalid, name)
	}

	vault := demoVaultV2()
	vault.Version = 3

	_, err := vault.SeatRule()
	require.ErrorIs(t, err, artifacts.ErrUnsupported)
}

func TestSeatRuleEqualityIgnoresHoldersButNotRoles(t *testing.T) {
	t.Parallel()

	current, err := demoVaultV2().SeatRule()
	require.NoError(t, err)

	replaced, err := replaceSeats(t, demoVaultV2(), map[string]byte{demoSeat(2): 0x40}).SeatRule()
	require.NoError(t, err)
	require.True(t, current.Equal(replaced), "a new holder on the same seat keeps the rule")

	swapped := demoVaultV2()
	swapped.AccessRule = accessrule.Rule{
		Required:  []uuid.UUID{demoLimitsID()},
		Optional:  []uuid.UUID{demoOwnerID(), demoManagerID()},
		Threshold: 1,
	}
	roles, err := swapped.SeatRule()
	require.NoError(t, err)
	require.False(t, current.Equal(roles), "seat 2 required and seat 1 optional is another rule")

	threshold := demoVaultV2()
	threshold.AccessRule.Threshold = 2
	more, err := threshold.SeatRule()
	require.NoError(t, err)
	require.False(t, current.Equal(more))
}

func TestSeatRuleAuthorizes(t *testing.T) {
	t.Parallel()

	rule, err := demoVaultV2().SeatRule()
	require.NoError(t, err)

	require.True(t, rule.Authorizes([]string{demoSeat(1), demoSeat(2)}))
	require.True(t, rule.Authorizes([]string{demoSeat(3), demoSeat(1), demoSeat(2)}))
	require.False(t, rule.Authorizes([]string{demoSeat(2), demoSeat(3)}), "the required seat is missing")
	require.False(t, rule.Authorizes([]string{demoSeat(1)}), "no optional seat")
	require.False(t, rule.Authorizes([]string{demoSeat(1), demoSeat(1)}), "a repeated seat counts once")
	require.False(t, rule.Authorizes([]string{demoSeat(1), artifacts.PartyName(demoLimitsID())}),
		"another form of a seat is another seat")

	two, err := vaultWithRule(t, 0, 3, 2).SeatRule()
	require.NoError(t, err)
	require.False(t, two.Authorizes([]string{demoSeat(0x20), demoSeat(0x20)}), "duplicates do not count twice")
	require.True(t, two.Authorizes([]string{demoSeat(0x20), demoSeat(0x22)}))

	repeated := artifacts.SeatRule{Required: nil, Optional: []string{demoSeat(2), demoSeat(2)}, Threshold: 2}
	require.False(t, repeated.Authorizes([]string{demoSeat(2)}), "a seat repeated in the rule counts once")

	require.False(t, artifacts.SeatRule{Required: nil, Optional: nil, Threshold: 0}.Authorizes(nil),
		"a rule that would authorize the empty set authorizes nothing")
}
