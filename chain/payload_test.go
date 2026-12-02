package chain_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/chain"
)

func TestIntentPayloadBudget(t *testing.T) {
	t.Parallel()

	// The limit is inclusive and belongs to the complete canonical family
	// payload, not to one calldata field or to the HTTP request body.
	payload := make([]byte, (1<<20)+1)
	require.NoError(t, chain.CheckIntentPayload(payload[:1<<20]))
	require.ErrorIs(t, chain.CheckIntentPayload(payload), chain.ErrIntentInvalid)
}
