package artifacts_test

import (
	"math"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
)

// holderIndex returns the index in m.Participants of the participant on seat.
func holderIndex(t *testing.T, m artifacts.VaultManifest, seat string) int {
	t.Helper()

	for i, participant := range m.Participants {
		if participant.Seat == seat {
			return i
		}
	}

	require.Failf(t, "no holder", "seat %s has no holder", seat)

	return -1
}

func TestCheckSuccessorAcceptsOneReplacement(t *testing.T) {
	t.Parallel()

	first := replaceSeats(t, demoVaultV2(), map[string]byte{demoSeat(2): 0x40})
	require.NoError(t, artifacts.CheckSuccessor(demoVaultV2(), first))

	second := replaceSeats(t, first, map[string]byte{demoSeat(3): 0x41})
	require.NoError(t, artifacts.CheckSuccessor(first, second), "a replacement may follow a replacement")

	// A seat may change holder again in a later version.
	again := replaceSeats(t, first, map[string]byte{demoSeat(2): 0x42})
	require.NoError(t, artifacts.CheckSuccessor(first, again))
}

func TestCheckSuccessorFromALayout1Root(t *testing.T) {
	t.Parallel()

	proposed := replaceSeats(t, demoVault(), map[string]byte{artifacts.PartyName(demoLimitsID()): 0x40})
	require.Equal(t, artifacts.PartyName(demoOwnerID()), proposed.Participants[0].Seat)
	require.NoError(t, artifacts.CheckSuccessor(demoVault(), proposed))

	renamed := proposed
	renamed.Participants = append([]artifacts.Participant(nil), proposed.Participants...)

	for i := range renamed.Participants {
		renamed.Participants[i].Seat = demoSeat(byte(i + 1))
	}

	require.NoError(t, renamed.Validate())
	requireRule(t, artifacts.CheckSuccessor(demoVault(), renamed), artifacts.SuccessorShapeChanged)
}

func TestCheckSuccessorRefusesAVersionThatIsNotNext(t *testing.T) {
	t.Parallel()

	current := demoVaultV2()
	middle := replaceSeats(t, current, map[string]byte{demoSeat(2): 0x40})

	cases := []struct {
		name     string
		current  artifacts.VaultManifest
		proposed func() artifacts.VaultManifest
	}{
		{"another vault", current, func() artifacts.VaultManifest {
			p := replaceSeats(t, current, map[string]byte{demoSeat(2): 0x40})
			p.VaultID = testUUID(t, 0x99)

			return p
		}},
		{"two versions deeper", current, func() artifacts.VaultManifest {
			p := replaceSeats(t, current, map[string]byte{demoSeat(2): 0x40})
			p.Sequence++

			return p
		}},
		{"the same depth", middle, func() artifacts.VaultManifest {
			p := replaceSeats(t, middle, map[string]byte{demoSeat(3): 0x41})
			p.Sequence = middle.Sequence

			return p
		}},
		{"the hash of another manifest", current, func() artifacts.VaultManifest {
			p := replaceSeats(t, current, map[string]byte{demoSeat(2): 0x40})
			p.PreviousVaultHash = demoVault().Hash()

			return p
		}},
		{"a created version", current, func() artifacts.VaultManifest {
			p := replaceSeats(t, current, map[string]byte{demoSeat(2): 0x40})
			p.Change, p.Sequence, p.PreviousVaultHash = artifacts.ChangeCreated, 0, ""

			return p
		}},
		{"layout 1", current, demoVault},
	}

	for _, tc := range cases {
		proposed := tc.proposed()
		require.NoError(t, proposed.Validate(), tc.name)
		requireRule(t, artifacts.CheckSuccessor(tc.current, proposed), artifacts.SuccessorNotNext)
	}
}

func TestCheckSuccessorRefusesAChangedShape(t *testing.T) {
	t.Parallel()

	cases := map[string]func(*artifacts.VaultManifest){
		"a seat renamed": func(m *artifacts.VaultManifest) {
			m.Participants[holderIndex(t, *m, demoSeat(3))].Seat = demoSeat(9)
		},
		"threshold changed": func(m *artifacts.VaultManifest) { m.AccessRule.Threshold = 2 },
		"a seat added": func(m *artifacts.VaultManifest) {
			holder, _ := newHolder(t, 0x41)
			holder.Seat = demoSeat(4)
			m.Participants = append(m.Participants, holder)
			m.AccessRule.Optional = append(m.AccessRule.Optional, holder.SignerID)
		},
	}

	for name, mutate := range cases {
		p := replaceSeats(t, demoVaultV2(), map[string]byte{demoSeat(2): 0x40})
		mutate(&p)
		require.NoError(t, p.Validate(), name)
		requireRule(t, artifacts.CheckSuccessor(demoVaultV2(), p), artifacts.SuccessorShapeChanged)
	}
}

// A role swap keeps the seats, the holders and the counts, and moves one
// seat between required and optional.
func TestCheckSuccessorRefusesARoleSwap(t *testing.T) {
	t.Parallel()

	p := replaceSeats(t, demoVaultV2(), map[string]byte{demoSeat(2): 0x40})
	// same seats, same holders as p, but the owner's seat becomes optional and the limits seat required
	p.AccessRule = accessrule.Rule{
		Required:  []uuid.UUID{testUUID(t, 0x40)},
		Optional:  []uuid.UUID{demoOwnerID(), demoManagerID()},
		Threshold: 1,
	}
	require.NoError(t, p.Validate())
	requireRule(t, artifacts.CheckSuccessor(demoVaultV2(), p), artifacts.SuccessorShapeChanged)
}

// A holder swap keeps the rule expressed by seats while two current holders
// exchange seats, so no seat gets a new holder and each moved holder takes a
// seat it never held.
func TestCheckSuccessorRefusesAHolderSwap(t *testing.T) {
	t.Parallel()

	// Limits and manager, both optional, exchange seats 2 and 3.
	p := replaceSeats(t, demoVaultV2(), map[string]byte{})
	p.Participants[1].Seat, p.Participants[2].Seat = demoSeat(3), demoSeat(2)
	require.NoError(t, p.Validate())
	requireRule(t, artifacts.CheckSuccessor(demoVaultV2(), p), artifacts.SuccessorHolderNotFresh)

	// Owner and limits exchange seats and roles, so the required seat 1 stays
	// required but is now held by the former limits signer.
	p = replaceSeats(t, demoVaultV2(), map[string]byte{})
	p.Participants[0].Seat, p.Participants[1].Seat = demoSeat(2), demoSeat(1)
	p.AccessRule = accessrule.Rule{
		Required:  []uuid.UUID{demoLimitsID()},
		Optional:  []uuid.UUID{demoOwnerID(), demoManagerID()},
		Threshold: 1,
	}
	require.NoError(t, p.Validate())

	before, err := demoVaultV2().SeatRule()
	require.NoError(t, err)
	after, err := p.SeatRule()
	require.NoError(t, err)
	require.True(t, before.Equal(after), "the swap must keep the rule expressed by seats")
	requireRule(t, artifacts.CheckSuccessor(demoVaultV2(), p), artifacts.SuccessorHolderNotFresh)
}

func TestCheckSuccessorRefusesAHolderThatIsNotFresh(t *testing.T) {
	t.Parallel()

	// A new signer id on seat 2 reusing a fingerprint of the holder it
	// replaces. Reusing a kept holder's fingerprint makes the proposal itself
	// invalid; TestCheckSuccessorRefusesAnInvalidManifest covers that.
	reused := map[string]func(*artifacts.Participant){
		"a current identity fingerprint": func(p *artifacts.Participant) {
			p.IdentityKeyFingerprint = demoLimitsIdentityFP
		},
		"a current encryption fingerprint": func(p *artifacts.Participant) {
			p.EncryptionKeyFingerprint = demoLimitsEncryptionFP
		},
		"a current identity fingerprint as its encryption fingerprint": func(p *artifacts.Participant) {
			p.EncryptionKeyFingerprint = demoLimitsIdentityFP
		},
		"a current encryption fingerprint as its identity fingerprint": func(p *artifacts.Participant) {
			p.IdentityKeyFingerprint = demoLimitsEncryptionFP
		},
	}

	for name, mutate := range reused {
		p := replaceSeats(t, demoVaultV2(), map[string]byte{demoSeat(2): 0x40})
		i := holderIndex(t, p, demoSeat(2))
		require.Equal(t, testUUID(t, 0x40), p.Participants[i].SignerID)
		mutate(&p.Participants[i])
		require.NoError(t, p.Validate(), name)
		requireRule(t, artifacts.CheckSuccessor(demoVaultV2(), p), artifacts.SuccessorHolderNotFresh)
	}

	// The current signer id on seat 2 with fingerprints that are not its own.
	fresh, _ := newHolder(t, 0x40)
	changed := map[string]func(*artifacts.Participant){
		"other fingerprints": func(p *artifacts.Participant) {
			p.IdentityKeyFingerprint = fresh.IdentityKeyFingerprint
			p.EncryptionKeyFingerprint = fresh.EncryptionKeyFingerprint
		},
		"another identity fingerprint": func(p *artifacts.Participant) {
			p.IdentityKeyFingerprint = fresh.IdentityKeyFingerprint
		},
		"another encryption fingerprint": func(p *artifacts.Participant) {
			p.EncryptionKeyFingerprint = fresh.EncryptionKeyFingerprint
		},
	}

	for name, mutate := range changed {
		p := replaceSeats(t, demoVaultV2(), map[string]byte{})
		i := holderIndex(t, p, demoSeat(2))
		require.Equal(t, demoLimitsID(), p.Participants[i].SignerID)
		mutate(&p.Participants[i])
		require.NoError(t, p.Validate(), name)
		requireRule(t, artifacts.CheckSuccessor(demoVaultV2(), p), artifacts.SuccessorHolderNotFresh)
	}
}

func TestCheckSuccessorKeepsAQuorum(t *testing.T) {
	t.Parallel()

	// replace lists participant indices i of vaultWithRule; the test replaces seat demoSeat(0x20+i) with seed 0x40+i
	const accepted, lost = artifacts.SuccessorRule(""), artifacts.SuccessorQuorumLost

	cases := []struct {
		name          string
		req, opt, thr int
		replace       []int
		wantRule      artifacts.SuccessorRule
	}{
		{"2 of 4, two seats", 0, 4, 2, []int{0, 1}, lost},
		{"2 of 4, one seat", 0, 4, 2, []int{0}, accepted},
		{"2 of 5, two seats", 0, 5, 2, []int{0, 1}, lost},
		{"3 of 5, two seats", 0, 5, 3, []int{0, 1}, accepted},
		{"required + 1 of 2, the required seat", 1, 2, 1, []int{0}, lost},
		{"required + 1 of 2, an optional seat", 1, 2, 1, []int{1}, accepted},
		{"2 of 2, one seat", 2, 0, 0, []int{0}, lost},
		{"2 of 3, one seat", 0, 3, 2, []int{0}, accepted},
	}

	for _, tc := range cases {
		base := vaultWithRule(t, tc.req, tc.opt, tc.thr)

		bySeat := map[string]byte{}
		for _, i := range tc.replace {
			bySeat[demoSeat(byte(0x20+i))] = byte(0x40 + i)
		}

		err := artifacts.CheckSuccessor(base, replaceSeats(t, base, bySeat))
		if tc.wantRule == accepted {
			require.NoError(t, err, tc.name)

			continue
		}

		requireRule(t, err, tc.wantRule)
	}
}

func TestCheckSuccessorRefusesNoChange(t *testing.T) {
	t.Parallel()

	p := replaceSeats(t, demoVaultV2(), map[string]byte{})
	require.NoError(t, p.Validate())
	requireRule(t, artifacts.CheckSuccessor(demoVaultV2(), p), artifacts.SuccessorNoChange)
}

func TestCheckSuccessorLimitsTheWindow(t *testing.T) {
	t.Parallel()

	p := replaceSeats(t, demoVaultV2(), map[string]byte{demoSeat(2): 0x40})
	p.ExpiresAtUnixMs = p.CreatedAtUnixMs + artifacts.RevisionMaxWindowMs
	require.NoError(t, artifacts.CheckSuccessor(demoVaultV2(), p))

	p.ExpiresAtUnixMs++
	requireRule(t, artifacts.CheckSuccessor(demoVaultV2(), p), artifacts.SuccessorWindowTooLong)

	// A window whose length does not fit in an int64 is not mistaken for a
	// short one.
	p.CreatedAtUnixMs, p.ExpiresAtUnixMs = math.MinInt64, math.MaxInt64
	require.NoError(t, p.Validate())
	requireRule(t, artifacts.CheckSuccessor(demoVaultV2(), p), artifacts.SuccessorWindowTooLong)
}

func TestCheckSuccessorRefusesAnInvalidManifest(t *testing.T) {
	t.Parallel()

	p := replaceSeats(t, demoVaultV2(), map[string]byte{demoSeat(2): 0x40})
	p.Participants[holderIndex(t, p, demoSeat(2))].IdentityKeyFingerprint = demoOwnerIdentityFP
	requireRule(t, artifacts.CheckSuccessor(demoVaultV2(), p), artifacts.SuccessorManifestInvalid)

	// A newcomer reusing a kept holder's fingerprint as its other key kind
	// names one key twice in the proposal.
	for _, reuse := range []func(*artifacts.Participant){
		func(p *artifacts.Participant) { p.EncryptionKeyFingerprint = demoOwnerIdentityFP },
		func(p *artifacts.Participant) { p.IdentityKeyFingerprint = demoManagerEncryptionFP },
	} {
		p := replaceSeats(t, demoVaultV2(), map[string]byte{demoSeat(2): 0x40})
		reuse(&p.Participants[holderIndex(t, p, demoSeat(2))])
		requireRule(t, artifacts.CheckSuccessor(demoVaultV2(), p), artifacts.SuccessorManifestInvalid)
	}

	invalid := demoVaultV2()
	invalid.VaultID = uuid.Nil
	good := replaceSeats(t, demoVaultV2(), map[string]byte{demoSeat(2): 0x40})
	requireRule(t, artifacts.CheckSuccessor(invalid, good), artifacts.SuccessorManifestInvalid)

	unsupported := good
	unsupported.Version = 3
	requireRule(t, artifacts.CheckSuccessor(demoVaultV2(), unsupported), artifacts.SuccessorManifestInvalid)
}

func TestSuccessorErrorNamesItsRule(t *testing.T) {
	t.Parallel()

	err := artifacts.CheckSuccessor(demoVaultV2(), replaceSeats(t, demoVaultV2(), map[string]byte{}))
	require.ErrorContains(t, err, string(artifacts.SuccessorNoChange))
}

// TestCheckSuccessorKeepsAnUnsupportedLayoutCause: a manifest of a layout
// this package does not know fails manifest_invalid, stays in the
// ErrInvalid class and keeps ErrUnsupported reachable.
func TestCheckSuccessorKeepsAnUnsupportedLayoutCause(t *testing.T) {
	t.Parallel()

	entries, _ := demoLineage(t, 1)

	unknownCurrent := entries[0].Manifest
	unknownCurrent.Version = artifacts.VaultManifestVersion2 + 1

	unknownProposed := entries[1].Manifest
	unknownProposed.Version = artifacts.VaultManifestVersion2 + 1

	for name, err := range map[string]error{
		"current":  artifacts.CheckSuccessor(unknownCurrent, entries[1].Manifest),
		"proposed": artifacts.CheckSuccessor(entries[0].Manifest, unknownProposed),
	} {
		requireRule(t, err, artifacts.SuccessorManifestInvalid)
		require.ErrorIs(t, err, artifacts.ErrUnsupported, name)
	}

	invalid := entries[1].Manifest
	invalid.Participants = nil
	err := artifacts.CheckSuccessor(entries[0].Manifest, invalid)
	requireRule(t, err, artifacts.SuccessorManifestInvalid)
	require.NotErrorIs(t, err, artifacts.ErrUnsupported, "an invalid manifest of a known layout")
}
