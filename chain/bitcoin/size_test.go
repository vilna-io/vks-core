package bitcoin_test

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/bitcoin"
)

// sizeIntent builds the intent both size vectors are cut for: two P2WPKH
// inputs owned by key G, a testnet P2WPKH recipient, no change -- or the
// change the caller asks for.
func sizeIntent(recipient string, changeSat uint64) bitcoin.TxIntent {
	ownScript := mustDecodeHex("0014751e76e8199196d454941c45d1b3a323f1433bd6")

	return bitcoin.TxIntent{
		Inputs: []bitcoin.Input{
			{TxID: "8f907925d2ebe48765103e6845c06f1f1bb4f11335e59719cf0450d0d35d9b4a",
				Vout: 0, Amount: 150000, ScriptPubKey: ownScript},
			{TxID: "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456",
				Vout: 1, Amount: 250000, ScriptPubKey: ownScript},
		},
		To:     recipient,
		Amount: 300000,
		Change: changeSat,
	}
}

// TestVirtualSizeP2WPKHTwoInputsTwoOutputs pins 209 vB: weight
// 38 (base) + 4 (the one-byte input-count varint at two inputs)
// + 2*272 (P2WPKH inputs) + 2*124 (22-byte outputs) = 834,
// ceil(834/4) = 209. The assembly task re-pins both values against the
// serialized transaction it builds.
func TestVirtualSizeP2WPKHTwoInputsTwoOutputs(t *testing.T) {
	t.Parallel()

	got := bitcoin.VirtualSize(
		sizeIntent("tb1qp853dkl45a55qrps2yj3ruy666sne30tqt7ggg", 98000),
		protocol.AddressFormatP2WPKHTestnet)
	require.Equal(t, 209, got)
}

// TestVirtualSizeP2SHOneInputOneOutput pins 134 vB for one P2SH-P2WPKH
// input and one 23-byte output: weight 38 + 4 (input-count varint) + 364
// + 128 = 534, ceil(534/4) = 134.
func TestVirtualSizeP2SHOneInputOneOutput(t *testing.T) {
	t.Parallel()

	intent := bitcoin.TxIntent{
		Inputs: []bitcoin.Input{
			{TxID: "8f907925d2ebe48765103e6845c06f1f1bb4f11335e59719cf0450d0d35d9b4a",
				Vout: 0, Amount: 150000,
				ScriptPubKey: mustDecodeHex("a914bcfeb728b584253d5f3f70bcb780e9ef218a68f487")},
		},
		To:     "2MxYhjCSfwFhuSPsHey4DVRttYvPurXREdU",
		Amount: 149000,
		Change: 0,
	}

	got := bitcoin.VirtualSize(intent, protocol.AddressFormatP2SHTestnet)
	require.Equal(t, 134, got)
}

func TestVirtualSizeZeroInputs(t *testing.T) {
	t.Parallel()

	intent := sizeIntent("tb1qp853dkl45a55qrps2yj3ruy666sne30tqt7ggg", 98000)
	intent.Inputs = nil

	got := bitcoin.VirtualSize(intent, protocol.AddressFormatP2WPKHTestnet)
	require.Equal(t, 0, got, "a size estimate without inputs is no estimate")
}

func TestVirtualSizeRefusesUnservedFormat(t *testing.T) {
	t.Parallel()

	got := bitcoin.VirtualSize(
		sizeIntent("tb1qp853dkl45a55qrps2yj3ruy666sne30tqt7ggg", 98000),
		protocol.AddressFormatP2TR)
	require.Equal(t, 0, got)
}

// TestVirtualSizeCountsInputCountVarintGrowth pins the CompactSize step at
// 253 inputs: the input-count varint grows from one byte to three, and an
// estimate that pinned it at one byte would understate a large
// consolidation by two vbytes -- overstating the fee rate, which is the
// number the manager reads. The expectation is computed from the standard
// weight arithmetic rather than copied from the implementation.
func TestVirtualSizeCountsInputCountVarintGrowth(t *testing.T) {
	t.Parallel()

	const (
		versionBytes          = 4
		locktimeBytes         = 4
		outputCountVarint     = 1
		markerAndFlagWeight   = 2
		p2wpkhInputNonWitness = 41  // outpoint, empty scriptSig, sequence
		p2wpkhInputWitness    = 108 // stack count, 72-byte signature push, 33-byte key push
		p2wpkhOutputBytes     = 31  // 8 value, 1 script length, 22 script
		weightPerVByte        = 4
	)

	ownScript := mustDecodeHex("0014751e76e8199196d454941c45d1b3a323f1433bd6")

	for _, count := range []int{252, 253} {
		t.Run(strconv.Itoa(count)+" inputs", func(t *testing.T) {
			t.Parallel()

			inputs := make([]bitcoin.Input, count)
			for i := range inputs {
				inputs[i] = bitcoin.Input{
					TxID:         fmt.Sprintf("%064x", i+1),
					Vout:         0,
					Amount:       10000,
					ScriptPubKey: ownScript,
				}
			}

			nonWitness := versionBytes + locktimeBytes +
				wire.VarIntSerializeSize(uint64(count)) + outputCountVarint +
				count*p2wpkhInputNonWitness + p2wpkhOutputBytes
			weight := nonWitness*weightPerVByte + markerAndFlagWeight + count*p2wpkhInputWitness
			want := (weight + weightPerVByte - 1) / weightPerVByte

			got := bitcoin.VirtualSize(bitcoin.TxIntent{
				Inputs: inputs,
				To:     "tb1qp853dkl45a55qrps2yj3ruy666sne30tqt7ggg",
				Amount: uint64(count) * 9000,
				Change: 0,
			}, protocol.AddressFormatP2WPKHTestnet)

			require.Equal(t, want, got)
		})
	}
}
