package tron_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-core/chain/tron"
)

func TestDecodeParamsRoundTrip(t *testing.T) {
	t.Parallel()

	for index, p := range []chain.Params{tron.TransferParams{To: "recipient", Amount: 42, RefBlockBytes: []byte{1, 2}, RefBlockHash: []byte{1, 2, 3, 4, 5, 6, 7, 8}, TimestampUnixMs: 1577836800000, ExpirationUnixMs: 1577836860000}} {
		t.Run(fmt.Sprintf("%s/%s/case-%d", p.Kind(), p.Form(), index), func(t *testing.T) {
			t.Parallel()

			i, err := tron.NewIntent("tron:728126428", p)
			require.NoError(t, err)
			decoded, err := (tron.Family{}).DecodeParams(i)
			require.NoError(t, err)
			require.Equal(t, p, decoded)
			require.Equal(t, p.Family(), decoded.Family())
			require.Equal(t, p.Kind(), decoded.Kind())
			require.Equal(t, p.Form(), decoded.Form())
			again, err := tron.NewIntent(i.ChainGID, decoded)
			require.NoError(t, err)
			require.Equal(t, i.Payload, again.Payload)
		})
	}
}

func TestDecodeParamsStructuralErrors(t *testing.T) {
	t.Parallel()

	i, err := tron.NewIntent(
		"tron:728126428",
		([]chain.Params{tron.TransferParams{To: "recipient", Amount: 42, RefBlockBytes: []byte{1, 2}, RefBlockHash: []byte{1, 2, 3, 4, 5, 6, 7, 8}, TimestampUnixMs: 1577836800000, ExpirationUnixMs: 1577836860000}})[0],
	)
	require.NoError(t, err)
	for name, change := range map[string]func(*chain.Intent){
		"foreign namespace": func(i *chain.Intent) { i.ChainGID = "solana:mainnet" },
		"unknown reference": func(i *chain.Intent) { i.ChainGID = "tron:unknown" },
		"unknown kind":      func(i *chain.Intent) { i.Kind = "unknown" },
		"version":           func(i *chain.Intent) { i.Payload = append([]byte(nil), i.Payload...); i.Payload[9] = 99 },
		"truncated":         func(i *chain.Intent) { i.Payload = i.Payload[:len(i.Payload)-1] },
		"trailer":           func(i *chain.Intent) { i.Payload = append(append([]byte(nil), i.Payload...), 0) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			bad := i
			change(&bad)
			_, err := tron.DecodeParams(bad)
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

func TestDecodeParamsExpiredHistory(t *testing.T) {
	t.Parallel()

	p := tron.TransferParams{
		To:               "recipient",
		Amount:           1,
		RefBlockBytes:    []byte{1, 2},
		RefBlockHash:     []byte{1, 2, 3, 4, 5, 6, 7, 8},
		TimestampUnixMs:  1577836800000,
		ExpirationUnixMs: 1577836860000,
	}
	i, err := tron.NewIntent("tron:728126428", p)
	require.NoError(t, err)
	decoded, err := tron.DecodeParams(i)
	require.NoError(t, err)
	require.Equal(t, p, decoded)
}

func TestDecodeParamsOwnsMemory(t *testing.T) {
	t.Parallel()

	p := tron.TransferParams{RefBlockBytes: []byte{1, 2}, RefBlockHash: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	i, err := tron.NewIntent("tron:728126428", p)
	require.NoError(t, err)
	decoded, err := tron.DecodeParams(i)
	require.NoError(t, err)
	got, ok := decoded.(tron.TransferParams)
	require.True(t, ok)
	got.RefBlockBytes[0] = 99
	got.RefBlockHash[0] = 99
	again, err := tron.DecodeParams(i)
	require.NoError(t, err)
	require.Equal(t, p, again)
}
