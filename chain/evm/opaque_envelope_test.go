package evm_test

import (
	"encoding/json"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/chain/evm"
)

type opaqueEnvelopeActionView struct {
	Event map[string]json.RawMessage `json:"event"`
	Built viewEnvelopeBuiltBody      `json:"built"`
}

func TestSponsorEnvelopeTreatsInnerCallAsOpaque(t *testing.T) {
	t.Parallel()

	userOps := evm.PackUserOp(erc20RecipientAddress, big.NewInt(1), []byte{0xde, 0xad, 0xbe, 0xef})
	account, intent := envelopeCarrying(t, userOps)
	plan, err := evm.Prepare(account, intent)
	require.NoError(t, err)

	view, err := evm.View(account, intent)
	require.NoError(t, err)
	require.Equal(t, plan.Requests[0].Message, view.Digests[0])

	var body struct {
		Action opaqueEnvelopeActionView `json:"action"`
	}
	require.NoError(t, json.Unmarshal(view.Body, &body))
	require.NotContains(t, body.Action.Event, "inner")
	require.Equal(t, "0", body.Action.Built.Value, "the sponsor pays gas, not the inner call's native value")
	to, err := evm.DeriveAddress(envelopeSponsoredAccount(t))
	require.NoError(t, err)
	require.Equal(t, to, body.Action.Built.To)
}
