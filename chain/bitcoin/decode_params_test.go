package bitcoin_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-core/chain/bitcoin"
)

func TestDecodeParamsRoundTrip(t *testing.T) {
	t.Parallel()

	for index, p := range []chain.Params{bitcoin.TransferParams{To: "recipient", Amount: 42, Inputs: []bitcoin.Input{{TxID: "a", Vout: 2, Amount: 100, ScriptPubKey: []byte{1, 2}}, {TxID: "b", Vout: 1, Amount: 200, ScriptPubKey: []byte{3, 4}}}}, bitcoin.TransferParams{To: "recipient", Amount: 42, Change: 11, Inputs: []bitcoin.Input{{TxID: "c", ScriptPubKey: []byte{5}}}}} {
		t.Run(fmt.Sprintf("%s/%s/case-%d", p.Kind(), p.Form(), index), func(t *testing.T) {
			t.Parallel()

			i, err := bitcoin.NewIntent("bip122:000000000019d6689c085ae165831e93", p)
			require.NoError(t, err)
			decoded, err := (bitcoin.Family{}).DecodeParams(i)
			require.NoError(t, err)
			require.Equal(t, p, decoded)
			require.Equal(t, p.Family(), decoded.Family())
			require.Equal(t, p.Kind(), decoded.Kind())
			require.Equal(t, p.Form(), decoded.Form())
			again, err := bitcoin.NewIntent(i.ChainGID, decoded)
			require.NoError(t, err)
			require.Equal(t, i.Payload, again.Payload)
		})
	}
}

func TestDecodeParamsStructuralErrors(t *testing.T) {
	t.Parallel()

	i, err := bitcoin.NewIntent(
		"bip122:000000000019d6689c085ae165831e93",
		([]chain.Params{bitcoin.TransferParams{To: "recipient", Amount: 42, Inputs: []bitcoin.Input{{TxID: "a", Vout: 2, Amount: 100, ScriptPubKey: []byte{1, 2}}, {TxID: "b", Vout: 1, Amount: 200, ScriptPubKey: []byte{3, 4}}}}, bitcoin.TransferParams{To: "recipient", Amount: 42, Change: 11, Inputs: []bitcoin.Input{{TxID: "c", ScriptPubKey: []byte{5}}}}})[0],
	)
	require.NoError(t, err)
	for name, change := range map[string]func(*chain.Intent){
		"foreign namespace": func(i *chain.Intent) { i.ChainGID = "solana:mainnet" },
		"unknown reference": func(i *chain.Intent) { i.ChainGID = "bip122:unknown" },
		"unknown kind":      func(i *chain.Intent) { i.Kind = "unknown" },
		"version":           func(i *chain.Intent) { i.Payload = append([]byte(nil), i.Payload...); i.Payload[9] = 99 },
		"truncated":         func(i *chain.Intent) { i.Payload = i.Payload[:len(i.Payload)-1] },
		"trailer":           func(i *chain.Intent) { i.Payload = append(append([]byte(nil), i.Payload...), 0) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			bad := i
			change(&bad)
			_, err := bitcoin.DecodeParams(bad)
			switch name {
			case "foreign namespace", "unknown reference":
				require.ErrorIs(t, err, chain.ErrChainGIDUnsupported)
			case "unknown kind":
				require.ErrorIs(t, err, chain.ErrKindUnsupported)
			default:
				require.ErrorIs(t, err, chain.ErrIntentInvalid)
			}
		})
	}
}

func TestDecodeParamsOwnsMemory(t *testing.T) {
	t.Parallel()

	p := bitcoin.TransferParams{Inputs: []bitcoin.Input{{TxID: "a", ScriptPubKey: []byte{1, 2}}}}
	i, err := bitcoin.NewIntent("bip122:000000000019d6689c085ae165831e93", p)
	require.NoError(t, err)
	decoded, err := bitcoin.DecodeParams(i)
	require.NoError(t, err)
	got, ok := decoded.(bitcoin.TransferParams)
	require.True(t, ok)
	got.Inputs[0].ScriptPubKey[0] = 99
	got.Inputs[0].TxID = "changed"
	again, err := bitcoin.DecodeParams(i)
	require.NoError(t, err)
	require.Equal(t, p, again)
}
