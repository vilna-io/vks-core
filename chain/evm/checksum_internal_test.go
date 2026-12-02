package evm

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestNormalizeAddressReproducesEIP55Vectors keeps the specification's own
// worked examples (eips.ethereum.org/EIPS/eip-55, "Test Cases": "All caps",
// "All Lower" and "Normal") as this package's independent anchor now that
// the checksum itself is cryptostd's: lowercasing each vector and running it
// through normalizeAddress must reproduce the exact string, byte for byte,
// so a dependency bump that broke the checksum would fail here, not in a
// sponsor comparison.
func TestNormalizeAddressReproducesEIP55Vectors(t *testing.T) {
	t.Parallel()

	vectors := []string{
		// All caps
		"0x52908400098527886E0F7030069857D2E4169EE7",
		"0x8617E340B3D01FA5F11F306F4090FD50E238070D",
		// All Lower
		"0xde709f2102306220921060314715629080e2fb77",
		"0x27b1fdb04752bbc536007a920d24acb045561c26",
		// Normal (mixed case)
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
		"0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
		"0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
		"0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
	}

	for _, want := range vectors {
		t.Run(want, func(t *testing.T) {
			t.Parallel()

			got, err := normalizeAddress(strings.ToLower(want))
			require.NoError(t, err)
			require.Equal(t, want, got,
				"normalizeAddress(%s) = %s, want %s", strings.ToLower(want), got, want)
		})
	}
}
