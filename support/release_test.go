package support_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/support"
)

func TestParseRelease(t *testing.T) {
	t.Parallel()

	accepted := map[string]support.Release{
		"0.10.0":               {0, 10, 0},
		"1.2.3":                {1, 2, 3},
		"0.0.0":                {0, 0, 0},
		"999999.999999.999999": {999999, 999999, 999999},
	}
	for in, want := range accepted {
		got, err := support.ParseRelease(in)
		require.NoError(t, err, in)
		require.Equal(t, want, got, in)
	}

	rejected := []string{
		"", "v0.1.0", "0.1", "0.1.0.0", "01.2.3", "0.1.0-rc1", "0.1.0+b",
		"1000000.0.0", " 0.1.0", "0.-1.0",
		strings.Repeat("1", 21), "999999.999999.9999990", // longer than 20 bytes
		"١.0.0",   // non-ASCII digit
		"+1.0.0",  // sign
		"1_0.0.0", // underscore
		"1.0.0\n", // trailing newline
	}
	for _, in := range rejected {
		_, err := support.ParseRelease(in)
		require.ErrorIs(t, err, support.ErrInvalid, "%q", in)
	}
}

func TestReleaseRoundTrip(t *testing.T) {
	t.Parallel()

	for _, r := range []support.Release{{0, 0, 0}, {0, 10, 0}, {1, 2, 3}, {999999, 999999, 999999}} {
		got, err := support.ParseRelease(r.String())
		require.NoError(t, err)
		require.Equal(t, r, got)
	}
}

func TestReleaseOrder(t *testing.T) {
	t.Parallel()

	ordered := []string{"0.9.9", "0.10.0", "0.10.1", "1.0.0"}
	for i := range ordered {
		a, err := support.ParseRelease(ordered[i])
		require.NoError(t, err)
		same := a
		require.Equal(t, 0, a.Compare(same))
		for j := i + 1; j < len(ordered); j++ {
			b, err := support.ParseRelease(ordered[j])
			require.NoError(t, err)
			require.Equal(t, -1, a.Compare(b), "%s < %s", a, b)
			require.Equal(t, 1, b.Compare(a), "%s > %s", b, a)
		}
	}
}

func TestLine(t *testing.T) {
	t.Parallel()

	r, err := support.ParseRelease("0.10.3")
	require.NoError(t, err)
	require.Equal(t, support.Line{Major: 0, Minor: 10}, r.Line())
	require.Equal(t, "0.10", r.Line().String())
	require.Equal(t, -1, support.Line{Major: 0, Minor: 9}.Compare(support.Line{Major: 0, Minor: 10}))
	require.Equal(t, 1, support.Line{Major: 1, Minor: 0}.Compare(support.Line{Major: 0, Minor: 99}))
	require.Equal(t, 0, support.Line{Major: 1, Minor: 2}.Compare(support.Line{Major: 1, Minor: 2}))
}

func TestReleaseValidate(t *testing.T) {
	t.Parallel()

	const bound = support.MaxReleaseNumber

	require.NoError(t, support.Release{Major: bound, Minor: bound, Patch: bound}.Validate())

	for _, r := range []support.Release{
		{Major: bound + 1, Minor: 0, Patch: 0},
		{Major: 0, Minor: bound + 1, Patch: 0},
		{Major: 0, Minor: 0, Patch: bound + 1},
	} {
		require.ErrorIs(t, r.Validate(), support.ErrInvalid, "%s", r)
	}
}
