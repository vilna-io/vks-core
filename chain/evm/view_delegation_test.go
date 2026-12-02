package evm_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-core/chain/evm"
)

// viewDelegationTxVector mirrors testdata/vectors/view_delegation.json's
// "tx" block: the subset of evm.TxIntent the delegation vector fixes.
type viewDelegationTxVector struct {
	ChainID      string `json:"chain_id"`
	AccountNonce string `json:"account_nonce"`
}

func (v viewDelegationTxVector) txIntent() evm.TxIntent {
	return evm.TxIntent{
		ChainID:      vectorUint64(v.ChainID),
		Action:       evm.ActionDelegation,
		AccountNonce: vectorUint64(v.AccountNonce),
	}
}

// viewDelegationEventBody mirrors view.go's own evmDelegationEventView.
type viewDelegationEventBody struct {
	AccountNonce string `json:"account_nonce"`
}

// viewDelegationActionBody mirrors view.go's evmActionView for
// Action.Delegation. Payment and Built are json.RawMessage rather than a
// concrete struct on purpose: unmarshalling JSON "null" into a concrete
// struct field silently leaves it at its zero value without proving the
// wire value was really null, and TestViewRendersTheDelegationVectorsRecordedBody
// below asserts the raw bytes equal exactly "null" instead of trusting
// that silently.
type viewDelegationActionBody struct {
	Kind    string                  `json:"kind"`
	ChainID string                  `json:"chain_id"`
	Payment json.RawMessage         `json:"payment"`
	Event   viewDelegationEventBody `json:"event"`
	Built   json.RawMessage         `json:"built"`
}

// viewDelegationBody mirrors view.go's evmTransactionView for the
// delegation case.
type viewDelegationBody struct {
	Family string                   `json:"family"`
	Action viewDelegationActionBody `json:"action"`
}

// viewDelegationVectorFile mirrors testdata/vectors/view_delegation.json's
// shape.
type viewDelegationVectorFile struct {
	Note string                 `json:"note"`
	Tx   viewDelegationTxVector `json:"tx"`
	Body viewDelegationBody     `json:"body"`
}

// TestViewRendersTheDelegationVectorsRecordedBody reads
// testdata/vectors/view_delegation.json and checks that View renders
// exactly the recorded body for the recorded intent: payment and built
// both literally "null" -- a revocation never pays gas itself and never
// becomes a broadcast-ready transaction of its own -- and event carrying
// account_nonce alone. Without this test the vector file is a comment
// nobody checks, not a check.
func TestViewRendersTheDelegationVectorsRecordedBody(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("testdata/vectors/view_delegation.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file viewDelegationVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)

	payload, err := evm.EncodeIntent(file.Tx.txIntent())
	require.NoError(t, err)

	intent := chain.Intent{
		ChainGID: viewChainGID,
		Kind:     evm.ActionDelegation.Kind(),
		Payload:  payload,
	}

	view, err := (evm.Family{}).View(demoAccount(t), intent)
	require.NoError(t, err)

	require.Equal(t, evm.ActionDelegation.Kind(), view.Kind)
	require.Equal(t, chain.FormIngredient, view.Form,
		"a revocation must never claim FormTransaction: it builds no broadcast-ready transaction")

	var body viewDelegationBody

	err = json.Unmarshal(view.Body, &body)
	require.NoError(t, err,
		"View's body is not valid JSON: %v", err)

	require.Equal(t, file.Body, body)
	require.JSONEq(t, "null", string(body.Action.Payment),
		"a delegation's own payment must be JSON null, not omitted or a rendered mode")
	require.JSONEq(t, "null", string(body.Action.Built),
		"a delegation's own built must be JSON null: it builds no transaction to render")
}
