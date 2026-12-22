package artifacts_test

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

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
