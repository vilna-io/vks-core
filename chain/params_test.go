package chain_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// nilProneParams is a params type whose accessors have VALUE receivers, the
// way every real family's params type declares them. That is what makes a
// typed nil pointer to it dangerous: the pointer's method set still carries
// the value receivers, so calling one dereferences the nil and panics.
// mustNotBeCalled is what proves NilParams answers before any accessor runs.
type nilProneParams struct {
	mustNotBeCalled func()
}

func (p nilProneParams) Family() protocol.Family {
	p.mustNotBeCalled()

	return protocol.FamilyBitcoin
}

func (p nilProneParams) Kind() protocol.IntentKind {
	p.mustNotBeCalled()

	return protocol.IntentKind("transfer")
}

func (p nilProneParams) Form() chain.Form {
	p.mustNotBeCalled()

	return chain.FormTransaction
}

// TestNilParamsSeesTypedNilPointers pins the distinction a bare `p == nil`
// cannot make: an interface holding a typed nil pointer is not a nil
// interface, and the families' NewIntent guards read it through this
// function precisely so the next thing they do -- call a value-receiver
// accessor -- cannot dereference nothing.
func TestNilParamsSeesTypedNilPointers(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		params chain.Params
		want   bool
	}{
		{name: "a nil interface carries no value", params: nil, want: true},
		{
			name:   "a typed nil pointer carries no value",
			params: (*nilProneParams)(nil),
			want:   true,
		},
		{
			name:   "a value carries one",
			params: nilProneParams{mustNotBeCalled: func() {}},
			want:   false,
		},
		{
			name:   "a pointer to a value carries one",
			params: &nilProneParams{mustNotBeCalled: func() {}},
			want:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.want, chain.NilParams(tc.params))
		})
	}
}

// TestNilParamsAnswersBeforeAnyAccessorRuns is the half the equality above
// cannot show: the typed nil pointer's accessors would panic if NilParams
// consulted them, so a green run here is what proves the guard is a
// question about the interface's value word and not about what the params
// report.
func TestNilParamsAnswersBeforeAnyAccessorRuns(t *testing.T) {
	t.Parallel()

	require.NotPanics(t, func() {
		require.True(t, chain.NilParams((*nilProneParams)(nil)))
	})
}
