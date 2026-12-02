package evm

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Equivalent address spellings must compare equally after normalization.
func TestNormalizeAddressAcceptsAMisCasedButValidAddress(t *testing.T) {
	t.Parallel()

	got, err := normalizeAddress("0xa34e1e389097409aa65Ff374aF50b402e4A8F5c3")
	require.NoError(t, err)
	require.Equal(t, "0xa34E1E389097409aA65Ff374Af50B402E4A8F5C3", got)
}

// TestNormalizeAddressRejectsInvalidHex is the addendum's companion case: a
// string that is not "0x" followed by exactly 40 hex characters must be
// refused before it ever reaches a comparison.
func TestNormalizeAddressRejectsInvalidHex(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"too short":      "0xa34e1e",
		"no 0x prefix":   "a34e1e389097409aa65Ff374aF50b402e4A8F5c3",
		"non-hex chars":  "0xzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
		"one byte short": "0xa34e1e389097409aa65Ff374aF50b402e4A8F5",
	}

	for name, addr := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := normalizeAddress(addr)
			require.Error(t, err,
				"normalizeAddress accepted %s (%q)", name, addr)
		})
	}
}
