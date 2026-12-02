package bitcoin_test

import (
	"testing"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/mempool"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/chain/bitcoin"
)

// TestDustThresholdsMatchBitcoinCore fixes the dust threshold for the five
// standard script shapes at Bitcoin Core's values (3 sat/vB relay
// policy): 294 for P2WPKH, 540 for P2SH-P2WPKH, 546 for P2PKH, 330 for
// P2TR and P2WSH. A value at the threshold is NOT dust; one below it is.
func TestDustThresholdsMatchBitcoinCore(t *testing.T) {
	t.Parallel()

	p2wpkh := mustDecodeHex("0014751e76e8199196d454941c45d1b3a323f1433bd6")
	p2shP2wpkh := mustDecodeHex("a914bcfeb728b584253d5f3f70bcb780e9ef218a68f487")
	p2pkh := mustDecodeHex("76a914751e76e8199196d454941c45d1b3a323f1433bd688ac")
	p2tr := append([]byte{0x51, 0x20}, make([]byte, 32)...)
	p2wsh := append([]byte{0x00, 0x20}, make([]byte, 32)...)

	require.Equal(t, uint64(294), bitcoin.DustThreshold(p2wpkh))
	require.Equal(t, uint64(540), bitcoin.DustThreshold(p2shP2wpkh))
	require.Equal(t, uint64(546), bitcoin.DustThreshold(p2pkh))
	require.Equal(t, uint64(330), bitcoin.DustThreshold(p2tr))
	require.Equal(t, uint64(330), bitcoin.DustThreshold(p2wsh))
}

// TestDustAgreesWithBtcdAtBoundary imports btcd's own dust rule as the
// oracle: for every script shape, a value at our threshold is not dust by
// btcd and a value one satoshi below is. If a btcd bump ever moves a
// threshold, this test is where the divergence is caught, and the README is
// where the divergence from Core is then named.
func TestDustAgreesWithBtcdAtBoundary(t *testing.T) {
	t.Parallel()

	scripts := [][]byte{
		mustDecodeHex("0014751e76e8199196d454941c45d1b3a323f1433bd6"),
		mustDecodeHex("a914bcfeb728b584253d5f3f70bcb780e9ef218a68f487"),
		mustDecodeHex("76a914751e76e8199196d454941c45d1b3a323f1433bd688ac"),
		append([]byte{0x51, 0x20}, make([]byte, 32)...),
		append([]byte{0x00, 0x20}, make([]byte, 32)...),
	}

	for _, script := range scripts {
		threshold := bitcoin.DustThreshold(script)

		atThreshold := &wire.TxOut{Value: int64(threshold), PkScript: script}
		require.False(t, mempool.IsDust(atThreshold, mempool.DefaultMinRelayTxFee),
			"script %x: %d sat must not be dust", script, threshold)

		belowThreshold := &wire.TxOut{Value: int64(threshold - 1), PkScript: script}
		require.True(t, mempool.IsDust(belowThreshold, mempool.DefaultMinRelayTxFee),
			"script %x: %d sat must be dust", script, threshold-1)
	}
}

// TestDustThresholdOfWitnessProgramShape pins the witness discount itself:
// the formula's spend size is 67 bytes for a witness program (107/4) and
// 148 bytes otherwise, which is the whole difference between 294 and 546.
func TestDustThresholdOfWitnessProgramShape(t *testing.T) {
	t.Parallel()

	require.True(t, txscript.IsWitnessProgram(mustDecodeHex(
		"0014751e76e8199196d454941c45d1b3a323f1433bd6")))
	require.False(t, txscript.IsWitnessProgram(mustDecodeHex(
		"a914bcfeb728b584253d5f3f70bcb780e9ef218a68f487")))

	// Sanity on the helper itself: a P2WPKH output serializes to 31 bytes,
	// and 3 * (31 + 41 + 26) == 294.
	out := wire.NewTxOut(294, mustDecodeHex(
		"0014751e76e8199196d454941c45d1b3a323f1433bd6"))
	require.Equal(t, 31, out.SerializeSize())
	require.Equal(t, mempool.DefaultMinRelayTxFee, btcutil.Amount(1000))
}
