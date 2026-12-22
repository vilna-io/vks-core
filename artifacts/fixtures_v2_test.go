package artifacts_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
)

// demoSeatBaseString is the id every demo seat is derived from; its last
// byte is replaced by the seat number, so every byte value names a distinct,
// valid seat.
const demoSeatBaseString = "019d0000-0000-7000-8000-0000000c0000"

// demoSeat returns seat number n of the demo fixtures.
func demoSeat(n byte) string {
	id := uuid.MustParse(demoSeatBaseString)
	id[15] = n

	return artifacts.NewSeat(id)
}

// demoVaultV2 is the demo vault in layout 2: the same three participants,
// rule and window as demoVault, with seats 1, 2 and 3 held by the owner, the
// limits signer and the manager, as the first version of its lineage.
func demoVaultV2() artifacts.VaultManifest {
	vault := demoVault()
	vault.Version = artifacts.VaultManifestVersion2
	vault.Sequence = 0
	vault.PreviousVaultHash = ""
	vault.Change = artifacts.ChangeCreated
	vault.Participants = append([]artifacts.Participant(nil), vault.Participants...)

	for i := range vault.Participants {
		vault.Participants[i].Seat = demoSeat(byte(i + 1))
	}

	return vault
}

// newHolder returns a fresh participant numbered seed with deterministic keys:
// its identity key pair and the fingerprint of a deterministic encryption
// key. Its seat is left empty for the caller to assign.
//
//nolint:unparam // the private key lets a test sign as the new holder
func newHolder(t *testing.T, seed byte) (artifacts.Participant, identity.PrivateKey) {
	t.Helper()

	pub, priv := keypairFromSeed(t, seed)

	encryptionPub, _, err := envelope.GenerateEncryptionKey(bytes.NewReader(bytes.Repeat([]byte{seed}, 32)))
	require.NoError(t, err)

	return artifacts.Participant{
		SignerID:                 testUUID(t, seed),
		Seat:                     "",
		IdentityKeyFingerprint:   pub.Fingerprint(),
		EncryptionKeyFingerprint: encryptionPub.Fingerprint(),
	}, priv
}

// oneDayMs is one day in milliseconds, the acceptance window of a
// replacement built by replaceSeats.
const oneDayMs int64 = 24 * 60 * 60 * 1000

// vaultWithRule returns a layout-2 created vault of required+optional
// participants: participant i is newHolder(t, 0x20+i) on seat
// demoSeat(0x20+i), the first required of them are required and the rest
// optional, with threshold optional signers needed.
func vaultWithRule(t *testing.T, required, optional, threshold int) artifacts.VaultManifest {
	t.Helper()

	vault := demoVaultV2()
	vault.Participants = nil
	vault.AccessRule = accessrule.Rule{Required: nil, Optional: nil, Threshold: threshold}

	for i := range required + optional {
		holder, _ := newHolder(t, byte(0x20+i))
		holder.Seat = demoSeat(byte(0x20 + i))
		vault.Participants = append(vault.Participants, holder)

		if i < required {
			vault.AccessRule.Required = append(vault.AccessRule.Required, holder.SignerID)
		} else {
			vault.AccessRule.Optional = append(vault.AccessRule.Optional, holder.SignerID)
		}
	}

	require.NoError(t, vault.Validate())

	return vault
}

// replaceSeats returns the replacement that follows base: one sequence
// deeper, naming base's hash, with the holder of each seat in bySeat replaced
// by newHolder(t, seed) on the same seat. The access rule is rewritten
// through the seat, so the new holder takes the old one's role, and the
// participants are re-sorted by signer id. Seats are named rather than
// indexed because that re-sorting moves participants. A layout-1 base keeps
// its derived seats. The window opens 1 ms after base's and lasts one day.
func replaceSeats(t *testing.T, base artifacts.VaultManifest, bySeat map[string]byte) artifacts.VaultManifest {
	t.Helper()

	next := base
	next.Version = artifacts.VaultManifestVersion2
	next.Sequence = base.Sequence + 1
	next.PreviousVaultHash = base.Hash()
	next.Change = artifacts.ChangeReplacement
	next.Participants = make([]artifacts.Participant, 0, len(base.Participants))

	renamed := map[uuid.UUID]uuid.UUID{}

	for _, participant := range base.Participants {
		seat, ok := base.SeatOf(participant.SignerID)
		require.True(t, ok)

		participant.Seat = seat

		if seed, replace := bySeat[seat]; replace {
			holder, _ := newHolder(t, seed)
			holder.Seat = seat
			renamed[participant.SignerID] = holder.SignerID
			participant = holder
		}

		next.Participants = append(next.Participants, participant)
	}

	slices.SortFunc(next.Participants, func(a, b artifacts.Participant) int {
		return bytes.Compare(a.SignerID[:], b.SignerID[:])
	})

	rename := func(ids []uuid.UUID) []uuid.UUID {
		out := make([]uuid.UUID, len(ids))
		for i, id := range ids {
			out[i] = id
			if to, ok := renamed[id]; ok {
				out[i] = to
			}
		}

		return out
	}

	next.AccessRule = accessrule.Rule{
		Required:  rename(base.AccessRule.Required),
		Optional:  rename(base.AccessRule.Optional),
		Threshold: base.AccessRule.Threshold,
	}
	next.CreatedAtUnixMs = base.CreatedAtUnixMs + 1
	next.ExpiresAtUnixMs = next.CreatedAtUnixMs + oneDayMs

	return next
}

// requireRule asserts that err is a *SuccessorError naming want and that it
// is in the ErrInvalid class.
func requireRule(t *testing.T, err error, want artifacts.SuccessorRule) {
	t.Helper()

	var se *artifacts.SuccessorError
	require.ErrorAs(t, err, &se)
	require.Equal(t, want, se.Rule, "%v", err)
	require.ErrorIs(t, err, artifacts.ErrInvalid)
}
