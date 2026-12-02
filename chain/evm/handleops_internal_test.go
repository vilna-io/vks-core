package evm

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestTypehashStringsCarryNoSpaces pins the two EIP-712 typehash preimages
// HandleOpsDigest hashes, byte for byte: EIP-712's own encoding rule takes
// the typehash preimage exact, and a stray space -- an accidental double
// space, or one after a comma -- would hash to a domain or struct no real
// delegate contract computes the same way. A test of the final digest alone
// (handleops_test.go) would not say which of the two strings drifted; this
// one does.
func TestTypehashStringsCarryNoSpaces(t *testing.T) {
	t.Parallel()

	require.Equal(t, "EIP712Domain(uint256 chainId,address verifyingContract)", domainTypehashString)
	require.Equal(t, "HandleOps(bytes32 data,uint256 nonce,address sponsor)", handleOpsTypehashString)

	for _, s := range []string{domainTypehashString, handleOpsTypehashString} {
		require.NotContains(t, s, ", ",
			"typehash string %q carries a space after a comma", s)
		require.NotContains(t, s, "  ",
			"typehash string %q carries a doubled space", s)
	}
}
