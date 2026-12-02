package accessrule

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBinomialAtTheMaxQuorumsValue(t *testing.T) {
	t.Parallel()
	{
		got := binomial(MaxQuorums, 1)
		require.Equal(t, MaxQuorums, got,
			"binomial(%d, 1) = %d, want %d", MaxQuorums, got, MaxQuorums)
	}

	const wantOverLimit = MaxQuorums + 1
	{
		got := binomial(MaxQuorums+1, 1)
		require.Equal(t, wantOverLimit, got,
			"binomial(%d, 1) = %d, want %d", MaxQuorums+1, got, wantOverLimit)
	}
}

// TestBinomialDoesNotOverflow is the direct regression test for the final
// review's finding: binomial(62, 28) computed via the naive incremental
// product overflowed int64 partway through and returned
// -309196571788882235 -- verified independently before this fix landed --
// which passed MinimalQuorums's "> MaxQuorums" guard and let combinations
// try to enumerate the true C(62,28) ≈ 3.5×10^17 subsets. binomial must
// now report a value clearly larger than any bound this package compares
// it against, not a value overflow happened to produce.
func TestBinomialDoesNotOverflow(t *testing.T) {
	t.Parallel()

	got := binomial(62, 28)
	require.Greater(t, got, MaxQuorums,
		"binomial(62, 28) = %d, want a value greater than MaxQuorums (%d) -- "+
			"got a value at or below it, the exact shape of the reported overflow", got, MaxQuorums)
	require.Equal(t, binomialOverflowSentinel, got,
		"binomial(62, 28) = %d, want the overflow sentinel %d", got, binomialOverflowSentinel)
}

// TestBinomialOverflowSentinelIsLargerThanMaxQuorums guards against the
// sentinel constant itself being defined below MaxQuorums by a future edit
// -- a mistake TestBinomialDoesNotOverflow alone would not catch, since it
// only compares binomial's output to the sentinel, not the sentinel to
// MaxQuorums.
func TestBinomialOverflowSentinelIsLargerThanMaxQuorums(t *testing.T) {
	t.Parallel()
	require.Greater(t, binomialOverflowSentinel, MaxQuorums,
		"binomialOverflowSentinel (%d) is not greater than MaxQuorums (%d)",
		binomialOverflowSentinel, MaxQuorums)
}
