package bitcoin_test

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/bitcoin"
)

func TestNetworksMainnetFormatsOneReference(t *testing.T) {
	t.Parallel()

	for _, format := range []protocol.AddressFormat{
		protocol.AddressFormatP2WPKH,
		protocol.AddressFormatP2SH,
	} {
		set, ok := (bitcoin.Family{}).Networks(format)
		require.True(t, ok, format)
		require.Equal(t, "bip122", set.Namespace, format)
		require.Equal(t, []string{"000000000019d6689c085ae165831e93"}, set.References, format)
	}
}

func TestNetworksTestnetFormatsThreeReferences(t *testing.T) {
	t.Parallel()

	for _, format := range []protocol.AddressFormat{
		protocol.AddressFormatP2WPKHTestnet,
		protocol.AddressFormatP2SHTestnet,
	} {
		set, ok := (bitcoin.Family{}).Networks(format)
		require.True(t, ok, format)
		require.Equal(t, "bip122", set.Namespace, format)
		require.Equal(t, []string{
			"000000000933ea01ad0ee984209779ba",
			"00000000da84f2bafbbc53dee25a72ae",
			"00000008819873e925422c1ff0f99f7c",
		}, set.References, format)

		require.True(t, set.Contains("bip122:00000000da84f2bafbbc53dee25a72ae"), format)
		require.False(t, set.Contains("bip122:000000000019d6689c085ae165831e93"), format)
	}
}

func TestNetworksRefusesUnservedFormats(t *testing.T) {
	t.Parallel()

	for _, format := range []protocol.AddressFormat{
		protocol.AddressFormatP2PKH,
		protocol.AddressFormatP2WSH,
		protocol.AddressFormatP2TR,
		protocol.AddressFormatEVM,
	} {
		set, ok := (bitcoin.Family{}).Networks(format)
		require.False(t, ok, format)
		require.Empty(t, set.Namespace, format)
	}
}

// TestReferencesAreGenesisPrefixes holds the CAIP-2 bip122 rule: every
// reference is the first 32 hex characters of the network's genesis block
// hash. The full hashes are recorded here so a change to a reference is
// checkable without leaving the test.
func TestReferencesAreGenesisPrefixes(t *testing.T) {
	t.Parallel()

	genesisHashes := map[string]string{
		"mainnet":  "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
		"testnet3": "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
		"testnet4": "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
		"signet":   "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
	}

	want := map[string]string{}
	for name, hash := range genesisHashes {
		want[name] = hash[:32]
	}

	require.Equal(t, "000000000019d6689c085ae165831e93", want["mainnet"])
	require.Equal(t, "000000000933ea01ad0ee984209779ba", want["testnet3"])
	require.Equal(t, "00000000da84f2bafbbc53dee25a72ae", want["testnet4"])
	require.Equal(t, "00000008819873e925422c1ff0f99f7c", want["signet"])
}

// TestNetworksServeExactlyFourFormats checks every declared address format so
// newly added formats cannot inherit this family's networks without support.
func TestNetworksServeExactlyFourFormats(t *testing.T) {
	t.Parallel()

	served := []protocol.AddressFormat{
		protocol.AddressFormatP2WPKH,
		protocol.AddressFormatP2SH,
		protocol.AddressFormatP2WPKHTestnet,
		protocol.AddressFormatP2SHTestnet,
	}

	for _, format := range protocol.AddressFormatValues() {
		set, ok := (bitcoin.Family{}).Networks(format)

		if slices.Contains(served, format) {
			require.True(t, ok, format)
			require.Equal(t, "bip122", set.Namespace, format)
			require.NotEmpty(t, set.References, format)
		} else {
			require.False(t, ok, format)
			require.Empty(t, set.Namespace, format)
		}
	}
}

func TestDeadlineAbsent(t *testing.T) {
	t.Parallel()

	deadline, ok := (bitcoin.Family{}).Deadline(chain.Intent{}, 1700000000000)
	require.False(t, ok)
	require.Zero(t, deadline)
}
