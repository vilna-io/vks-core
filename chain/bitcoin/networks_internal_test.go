package bitcoin

import (
	"testing"

	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
)

func TestNetworkNameByReference(t *testing.T) {
	t.Parallel()

	_, name, err := paramsFor("bip122:00000000da84f2bafbbc53dee25a72ae")
	require.NoError(t, err)
	require.Equal(t, "testnet4 (bip122:00000000da84f2bafbbc53dee25a72ae)", name)
}

func TestParamsForRejectsForeignAndUnknownGIDs(t *testing.T) {
	t.Parallel()

	for _, gid := range []string{
		"eip155:11155111",
		"bip122:00000000000000000000000000000000",
		"bip122",
		"",
	} {
		_, _, err := paramsFor(gid)
		require.ErrorIs(t, err, chain.ErrChainGIDUnsupported, gid)
	}
}

// TestTestnetRowsShareOneAddressEncoding documents why one testnet row may
// reuse TestNet3Params and why a signet address still decodes under the
// testnet format's params: all three testnets encode addresses identically
// (bech32 hrp "tb", the same version bytes), which the Params values carry
// as fields even though signet keeps its own Params value. The decoding
// side of the same claim is TestTestnetParamsCoverAllThreeReferences.
func TestTestnetRowsShareOneAddressEncoding(t *testing.T) {
	t.Parallel()

	tn3 := &chaincfg.TestNet3Params

	for _, row := range networkTable() {
		if row.name == "mainnet" {
			continue
		}

		require.Equal(t, tn3.Bech32HRPSegwit, row.params.Bech32HRPSegwit, row.name)
		require.Equal(t, tn3.PubKeyHashAddrID, row.params.PubKeyHashAddrID, row.name)
		require.Equal(t, tn3.ScriptHashAddrID, row.params.ScriptHashAddrID, row.name)
		require.Equal(t, tn3.WitnessPubKeyHashAddrID, row.params.WitnessPubKeyHashAddrID, row.name)
		require.Equal(t, tn3.WitnessScriptHashAddrID, row.params.WitnessScriptHashAddrID, row.name)
	}

	require.Same(t, tn3, paramsForMust(t, "bip122:"+testnet3Reference))
	require.Same(t, tn3, paramsForMust(t, "bip122:"+testnet4Reference))
	require.Same(t, &chaincfg.SigNetParams, paramsForMust(t, "bip122:"+signetReference))
}

func paramsForMust(t *testing.T, gid string) *chaincfg.Params {
	t.Helper()

	params, _, err := paramsFor(gid)
	require.NoError(t, err)

	return params
}
