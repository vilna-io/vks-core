package bitcoin

import (
	"testing"

	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

// TestMaxInputsStaysUnderStandardness pins the bounded transfer shape.
// Generic ordered transactions also enforce their complete output size.
func TestMaxInputsStaysUnderStandardness(t *testing.T) {
	t.Parallel()

	// The heaviest shape: every input of the nested P2SH-P2WPKH kind, the
	// longest recipient script reachable through scriptLengthOf, and a
	// change output of the account's own 23-byte P2SH-P2WPKH kind.
	//
	// P2WSH and P2TR are the longest accepted recipient scripts at 34 bytes.
	// Bare public-key recipients are rejected before script construction.
	const (
		longestRecipientScript = 34
		p2shChangeScript       = 23
	)

	weight := txBaseWeight +
		wire.VarIntSerializeSize(uint64(maxInputs))*weightUnitsPerVByte +
		maxInputs*p2shP2wpkhInputWeight +
		recipientWeight(longestRecipientScript) +
		recipientWeight(p2shChangeScript)

	vsize := (weight + weightUnitsPerVByte - 1) / weightUnitsPerVByte

	require.Less(t, vsize, maxStandardVSize,
		"maxInputs admits a transaction above the standardness ceiling: "+
			"either lower the bound or start refusing on size")
}
