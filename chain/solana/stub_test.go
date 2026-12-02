package solana_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/solana"
	"github.com/vilna-io/vks-core/protocol"
)

// Compile-time proof that the seam admits Solana. The value of this test is
// entirely in the fact that it compiles.
var _ chain.Family = solana.Family{}

// foreignParams is a Params implementation no family owns, standing in for
// another family's payload description arriving at this one.
type foreignParams struct{}

func (foreignParams) Family() protocol.Family   { return protocol.FamilyEVM }
func (foreignParams) Kind() protocol.IntentKind { return protocol.IntentKind("transfer") }
func (foreignParams) Form() chain.Form          { return chain.FormTransaction }

// TestStubRefusesEveryFormat walks all declared address formats rather than
// the ones that will one day be Solana's. A stub that answered Networks for
// even one of them would let an account be created against a family that
// cannot derive its address -- the refusal has to be total to be safe, and
// only iterating the full vocabulary can say that it is.
func TestStubRefusesEveryFormat(t *testing.T) {
	t.Parallel()

	family := solana.Family{}
	require.Equal(t, protocol.FamilySolana, family.ID())
	require.Nil(t, family.Actions(), "the stub owns no Params type yet, so it accepts no action")

	for _, format := range protocol.AddressFormatValues() {
		_, ok := family.Networks(format)
		require.False(t, ok, "the stub named a network set for %s", format)

		_, err := family.DeriveAddress(chain.Account{Format: format})
		require.ErrorIs(t, err, chain.ErrUnsupportedAddressFormat, "format %s", format)
	}
}

// Unsupported operations must reject inputs rather than report success or a deadline.
func TestStubRefusesEveryOperation(t *testing.T) {
	t.Parallel()

	family := solana.Family{}

	// The chain id belongs to another family on purpose: the refusal is
	// about the params, so no chain id of any namespace should change it.
	_, err := family.NewIntent("bip122:000000000019d6689c085ae165831e93", nil)
	require.ErrorIs(t, err, chain.ErrParamsForeign)

	_, err = family.NewIntent("bip122:000000000019d6689c085ae165831e93", foreignParams{})
	require.ErrorIs(t, err, chain.ErrParamsForeign)

	_, err = family.Prepare(chain.Account{}, chain.Intent{})
	require.ErrorIs(t, err, chain.ErrKindUnsupported)

	_, err = family.View(chain.Account{}, chain.Intent{})
	require.ErrorIs(t, err, chain.ErrKindUnsupported)

	_, err = family.Assemble(chain.Intent{}, chain.SigningPlan{}, nil)
	require.ErrorIs(t, err, chain.ErrKindUnsupported)

	_, ok := family.Deadline(chain.Intent{}, 0)
	require.False(t, ok, "a stub cannot know a network deadline")
}
