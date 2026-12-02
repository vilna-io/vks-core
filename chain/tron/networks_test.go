package tron_test

import (
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/tron"
)

// TestNetworksListsThreeReferences pins the three networks a Tron account
// may be used on: mainnet and the two testnets this module's network table
// carries. Unlike EVM, whose network set is the whole eip155 namespace,
// Tron's references are enumerated: each names exactly one network whose
// genesis hash the reference decimal is derived from.
func TestNetworksListsThreeReferences(t *testing.T) {
	t.Parallel()

	networks, ok := (tron.Family{}).Networks(protocol.AddressFormatTron)
	require.True(t, ok, "Networks reported false for the one format Tron has")
	require.Equal(t, "tron", networks.Namespace)

	require.Len(t, networks.References, 3,
		"the Tron network table carries mainnet, Nile and Shasta and nothing else")

	require.True(t, networks.Contains("tron:728126428"),
		"mainnet (tron:728126428) must be admitted")
	require.True(t, networks.Contains("tron:3448148188"),
		"Nile (tron:3448148188) must be admitted")
	require.True(t, networks.Contains("tron:2494104990"),
		"Shasta (tron:2494104990) must be admitted")

	require.False(t, networks.Contains("tron:1"),
		"a made-up tron reference must not be admitted")
	require.False(t, networks.Contains("eip155:11155111"),
		"an EVM chain id must not be admitted by a Tron network set")
}

// TestReferenceDerivedFromGenesis documents where the table's numbers come
// from: each CAIP-2 reference is the big-endian decimal of the network's
// genesis block hash's last four bytes. The tails below are transcribed
// from those hashes, not fetched, so this test notices an edit to the
// table's decimals -- not a wrong tail, which only the live network
// answers for.
func TestReferenceDerivedFromGenesis(t *testing.T) {
	t.Parallel()

	cases := map[string]string{ // chain gid -> last four bytes of the genesis hash
		"tron:728126428":  "2b6653dc", // mainnet
		"tron:3448148188": "cd8690dc", // Nile
		"tron:2494104990": "94a9059e", // Shasta
	}

	networks, ok := (tron.Family{}).Networks(protocol.AddressFormatTron)
	require.True(t, ok)

	for gid, tailHex := range cases {
		t.Run(gid, func(t *testing.T) {
			t.Parallel()

			tail, err := hex.DecodeString(tailHex)
			require.NoError(t, err,
				"test fixture: invalid hex %q: %v", tailHex, err)

			want := binary.BigEndian.Uint32(tail)

			// The reference is the tail's big-endian value written in
			// decimal -- the derivation stated, not hand-copied.
			wantGID := networks.Namespace + ":" + strconv.FormatUint(uint64(want), 10)

			require.Equal(t, wantGID, gid,
				"the table's reference must be the genesis hash tail in decimal")
			require.True(t, networks.Contains(gid))
		})
	}
}

// TestDeadlineIsExpiration pins the one network-side window Tron imposes:
// the intent's own expiration_unix_ms, which java-tron refuses to honour a
// transaction past. The deadline is knowable from the payload alone -- EVM
// reports no deadline at all, and this is the seam method where the two
// families differ. A payload that does not decode yields no deadline rather
// than an error: Deadline answers questions about usable intents, and an
// unusable one is caught where it is decoded.
func TestDeadlineIsExpiration(t *testing.T) {
	t.Parallel()

	payload, err := tron.EncodeIntent(demoIntent())
	require.NoError(t, err)

	intent := chain.Intent{
		ChainGID: "tron:3448148188",
		Kind:     tron.ActionTransfer.Kind(),
		Payload:  payload,
	}

	deadline, ok := (tron.Family{}).Deadline(intent, 1757300000000)
	require.True(t, ok, "Tron must report a deadline")
	require.Equal(t, int64(1757303600000), deadline,
		"the deadline is the intent's own expiration_unix_ms")

	_, ok = (tron.Family{}).Deadline(chain.Intent{
		ChainGID: "tron:3448148188",
		Kind:     tron.ActionTransfer.Kind(),
		Payload:  []byte{0xde, 0xad},
	}, 1757300000000)
	require.False(t, ok, "an undecodable payload yields no deadline")
}
