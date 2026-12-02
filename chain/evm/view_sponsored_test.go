package evm_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-core/chain/evm"
)

// viewSponsoredAuthorizationHintVector mirrors the "authorization" object
// inside testdata/vectors/view_sponsored.json's "tx" block: the unsigned
// half of an installation, delegate and account_nonce alone (the signing
// ceremony is what supplies chain id, y_parity, r and s -- authorization.json's
// own concern, not this vector's).
type viewSponsoredAuthorizationHintVector struct {
	Delegate     string `json:"delegate"`
	AccountNonce string `json:"account_nonce"`
}

// viewSponsoredTxVector mirrors testdata/vectors/view_sponsored.json's "tx"
// block: the subset of evm.TxIntent the vector fixes for a sponsored
// transfer carrying a fresh authorization hint.
type viewSponsoredTxVector struct {
	ChainID       string                               `json:"chain_id"`
	To            string                               `json:"to"`
	Value         string                               `json:"value"`
	Sponsor       string                               `json:"sponsor"`
	DelegateNonce string                               `json:"delegate_nonce"`
	Authorization viewSponsoredAuthorizationHintVector `json:"authorization"`
}

func (v viewSponsoredTxVector) txIntent() evm.TxIntent {
	return evm.TxIntent{
		ChainID: vectorUint64(v.ChainID),
		Action:  evm.ActionTransfer,
		Payment: evm.Payment{Sponsored: &evm.SponsoredPayment{
			Sponsor:       v.Sponsor,
			DelegateNonce: vectorUint64(v.DelegateNonce),
			Authorization: &evm.Authorization{
				Delegate:     v.Authorization.Delegate,
				AccountNonce: vectorUint64(v.Authorization.AccountNonce),
			},
		}},
		To:    v.To,
		Value: v.Value,
	}
}

// viewSponsoredPaymentBody mirrors view.go's own unexported
// evmSponsoredPaymentView.
type viewSponsoredPaymentBody struct {
	Mode          string                               `json:"mode"`
	Sponsor       string                               `json:"sponsor"`
	DelegateNonce string                               `json:"delegate_nonce"`
	Authorization viewSponsoredAuthorizationHintVector `json:"authorization"`
}

// viewSponsoredEventBody mirrors view.go's own evmTransferEventView -- a
// sponsored transfer's event carries the same to/value fields a self-paid
// one does; only payment and built differ.
type viewSponsoredEventBody struct {
	To    string `json:"to"`
	Value string `json:"value"`
}

// viewSponsoredActionBody mirrors view.go's evmActionView for a sponsored
// transfer. Built is json.RawMessage, not a concrete struct, so the test
// below can assert the raw wire value is exactly "null" rather than trust
// that an unmarshalled zero value proves it (view_delegation_test.go's own
// reasoning for the same choice).
type viewSponsoredActionBody struct {
	Kind    string                   `json:"kind"`
	ChainID string                   `json:"chain_id"`
	Payment viewSponsoredPaymentBody `json:"payment"`
	Event   viewSponsoredEventBody   `json:"event"`
	Built   json.RawMessage          `json:"built"`
}

// viewSponsoredBody mirrors view.go's evmTransactionView for the sponsored
// case.
type viewSponsoredBody struct {
	Family string                  `json:"family"`
	Action viewSponsoredActionBody `json:"action"`
}

// viewSponsoredVectorFile mirrors testdata/vectors/view_sponsored.json's
// shape.
type viewSponsoredVectorFile struct {
	Note string                `json:"note"`
	Tx   viewSponsoredTxVector `json:"tx"`
	Body viewSponsoredBody     `json:"body"`
}

// Reproduce the recorded review body, including a null built transaction and
// authorization-before-action digest order.
func TestViewRendersTheSponsoredVectorsRecordedBody(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("testdata/vectors/view_sponsored.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file viewSponsoredVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)

	payload, err := evm.EncodeIntent(file.Tx.txIntent())
	require.NoError(t, err)

	intent := chain.Intent{
		ChainGID: viewChainGID,
		Kind:     evm.ActionTransfer.Kind(),
		Payload:  payload,
	}

	acc := demoAccount(t)

	view, err := (evm.Family{}).View(acc, intent)
	require.NoError(t, err)

	require.Equal(t, evm.ActionTransfer.Kind(), view.Kind)
	require.Equal(t, chain.FormIngredient, view.Form,
		"a sponsored payment must never claim FormTransaction: it builds no broadcast-ready transaction of its own")
	require.Len(t, view.Digests, 2,
		"a sponsored payment carrying a fresh authorization signs two requests")

	var body viewSponsoredBody

	err = json.Unmarshal(view.Body, &body)
	require.NoError(t, err,
		"View's body is not valid JSON: %v", err)

	require.Equal(t, file.Body, body)
	require.JSONEq(t, "null", string(body.Action.Built),
		"a sponsored payment's own built must be JSON null: it builds an ingredient, not a transaction")

	plan, err := evm.Prepare(acc, intent)
	require.NoError(t, err)
	require.Len(t, plan.Requests, 2)
	require.Equal(t, "authorization", plan.Requests[0].Label,
		"the installation authorization is signed first")
	require.Equal(t, "action", plan.Requests[1].Label,
		"the HandleOps digest is signed second")
}
