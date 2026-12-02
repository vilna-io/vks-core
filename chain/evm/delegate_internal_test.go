package evm

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Allowlist entries must match the canonical EIP-55 spelling used for comparison.
func TestDelegateTableIsChecksummed(t *testing.T) {
	t.Parallel()

	for chainID, entry := range delegateTable() {
		want, err := normalizeAddress(strings.ToLower(entry.Address))
		require.NoError(t, err)
		require.Equal(t, want, entry.Address,
			"delegateTable[%d].Address is not EIP-55 checksummed: got %s, want %s",
			chainID, entry.Address, want)
	}
}
