package evm_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-core/chain/evm"
)

// viewEnvelopeTxVector mirrors testdata/vectors/view_envelope.json's "tx"
// block: the subset of evm.TxIntent the vector fixes for a sponsor_envelope
// carrying a fresh installation authorization. IngredientHex is the raw
// canonical-encoded ingredient bytes (EncodeIngredient's own output), not
// its own decomposed fields -- the same discipline evm_signing_hash.json's
// payload_hex already holds for a whole intent.
type viewEnvelopeTxVector struct {
	ChainID              string `json:"chain_id"`
	To                   string `json:"to"`
	Nonce                string `json:"nonce"`
	GasLimit             string `json:"gas_limit"`
	MaxFeePerGas         string `json:"max_fee_per_gas"`
	MaxPriorityFeePerGas string `json:"max_priority_fee_per_gas"`
	IngredientHex        string `json:"ingredient_hex"`
}

func (v viewEnvelopeTxVector) txIntent() evm.TxIntent {
	ingredient, _ := hex.DecodeString(
		v.IngredientHex,
	) //nolint:errcheck // a bad hex string fails loudly downstream: Prepare/View refuse an ingredient that does not decode

	return evm.TxIntent{
		ChainID: vectorUint64(v.ChainID),
		Action:  evm.ActionSponsorEnvelope,
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce: vectorUint64(v.Nonce), GasLimit: vectorUint64(v.GasLimit),
			MaxFeePerGas: v.MaxFeePerGas, MaxPriorityFeePerGas: v.MaxPriorityFeePerGas,
		}},
		To:         v.To,
		Ingredient: ingredient,
	}
}

// viewEnvelopeSelfPaymentBody mirrors view.go's own evmSelfPaymentView, the
// shape a sponsor_envelope's own "payment" always carries (design section
// 3: an envelope's payment is EVMSelfPayment directly, never the
// self/sponsored union).
type viewEnvelopeSelfPaymentBody struct {
	Mode                 string `json:"mode"`
	Nonce                string `json:"nonce"`
	GasLimit             string `json:"gas_limit"`
	MaxFeePerGas         string `json:"max_fee_per_gas"`
	MaxPriorityFeePerGas string `json:"max_priority_fee_per_gas"`
}

// viewEnvelopeAuthTupleBody mirrors view.go's own evmAuthorizationTupleView
// for a signed tuple: r and s carry the required "0x" prefix.
type viewEnvelopeAuthTupleBody struct {
	ChainID  string `json:"chain_id"`
	Delegate string `json:"delegate"`
	Nonce    string `json:"nonce"`
	YParity  uint8  `json:"y_parity"`
	R        string `json:"r"`
	S        string `json:"s"`
}

// viewEnvelopeBuiltBody mirrors view.go's own evmBuiltTxView for an
// envelope's own built transaction -- never null, type 2 or 4.
type viewEnvelopeBuiltBody struct {
	Type                 int                         `json:"type"`
	To                   string                      `json:"to"`
	Value                string                      `json:"value"`
	Calldata             string                      `json:"calldata"`
	Nonce                string                      `json:"nonce"`
	GasLimit             string                      `json:"gas_limit"`
	MaxFeePerGas         string                      `json:"max_fee_per_gas"`
	MaxPriorityFeePerGas string                      `json:"max_priority_fee_per_gas"`
	AuthorizationList    []viewEnvelopeAuthTupleBody `json:"authorization_list"`
}

// viewEnvelopeEventBody mirrors view.go's own evmSponsorEnvelopeEventView.
type viewEnvelopeEventBody struct {
	To            string                     `json:"to"`
	Authorization *viewEnvelopeAuthTupleBody `json:"authorization"`
}

// viewEnvelopeActionBody mirrors view.go's evmActionView for
// Action.SponsorEnvelope.
type viewEnvelopeActionBody struct {
	Kind    string                      `json:"kind"`
	ChainID string                      `json:"chain_id"`
	Payment viewEnvelopeSelfPaymentBody `json:"payment"`
	Event   viewEnvelopeEventBody       `json:"event"`
	Built   viewEnvelopeBuiltBody       `json:"built"`
}

// viewEnvelopeBody mirrors view.go's evmTransactionView for the
// sponsor_envelope case.
type viewEnvelopeBody struct {
	Family string                 `json:"family"`
	Action viewEnvelopeActionBody `json:"action"`
}

// viewEnvelopeVectorFile mirrors testdata/vectors/view_envelope.json's
// shape.
type viewEnvelopeVectorFile struct {
	Note string               `json:"note"`
	Tx   viewEnvelopeTxVector `json:"tx"`
	Body viewEnvelopeBody     `json:"body"`
}

// TestViewRendersTheEnvelopeVectorsRecordedBody checks funding and authorization
// facts against the qualified vector, without reconstructing an inner action.
func TestViewRendersTheEnvelopeVectorsRecordedBody(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("testdata/vectors/view_envelope.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file viewEnvelopeVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)

	payload, err := evm.EncodeIntent(file.Tx.txIntent())
	require.NoError(t, err)

	intent := chain.Intent{
		ChainGID: viewChainGID,
		Kind:     evm.ActionSponsorEnvelope.Kind(),
		Payload:  payload,
	}

	view, err := (evm.Family{}).View(demoAccount(t), intent)
	require.NoError(t, err)

	require.Equal(t, evm.ActionSponsorEnvelope.Kind(), view.Kind)
	require.Equal(t, chain.FormTransaction, view.Form,
		"an envelope always broadcasts, never an ingredient of its own")
	require.Len(t, view.Digests, 1,
		"an envelope signs exactly one request, the transaction itself")

	var body viewEnvelopeBody

	err = json.Unmarshal(view.Body, &body)
	require.NoError(t, err,
		"View's body is not valid JSON: %v", err)

	require.Equal(t, file.Body, body)
	require.Equal(t, 4, body.Action.Built.Type,
		"the fixture carries a fresh authorization tuple, so its envelope must build type 4")
}

// viewSponsorDelegationTxVector mirrors
// testdata/vectors/view_sponsor_delegation.json's "tx" block.
type viewSponsorDelegationTxVector struct {
	ChainID              string `json:"chain_id"`
	To                   string `json:"to"`
	Nonce                string `json:"nonce"`
	GasLimit             string `json:"gas_limit"`
	MaxFeePerGas         string `json:"max_fee_per_gas"`
	MaxPriorityFeePerGas string `json:"max_priority_fee_per_gas"`
	IngredientHex        string `json:"ingredient_hex"`
}

func (v viewSponsorDelegationTxVector) txIntent() evm.TxIntent {
	ingredient, _ := hex.DecodeString(v.IngredientHex) //nolint:errcheck // a bad hex string fails loudly downstream

	return evm.TxIntent{
		ChainID: vectorUint64(v.ChainID),
		Action:  evm.ActionSponsorDelegation,
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce: vectorUint64(v.Nonce), GasLimit: vectorUint64(v.GasLimit),
			MaxFeePerGas: v.MaxFeePerGas, MaxPriorityFeePerGas: v.MaxPriorityFeePerGas,
		}},
		To:         v.To,
		Ingredient: ingredient,
	}
}

// viewSponsorDelegationEventBody mirrors view.go's own
// evmSponsorDelegationEventView: authorization is never null.
type viewSponsorDelegationEventBody struct {
	To            string                    `json:"to"`
	Authorization viewEnvelopeAuthTupleBody `json:"authorization"`
}

// viewSponsorDelegationActionBody mirrors view.go's evmActionView for
// Action.SponsorDelegation.
type viewSponsorDelegationActionBody struct {
	Kind    string                         `json:"kind"`
	ChainID string                         `json:"chain_id"`
	Payment viewEnvelopeSelfPaymentBody    `json:"payment"`
	Event   viewSponsorDelegationEventBody `json:"event"`
	Built   viewEnvelopeBuiltBody          `json:"built"`
}

// viewSponsorDelegationBody mirrors view.go's evmTransactionView for the
// sponsor_delegation case.
type viewSponsorDelegationBody struct {
	Family string                          `json:"family"`
	Action viewSponsorDelegationActionBody `json:"action"`
}

// viewSponsorDelegationVectorFile mirrors
// testdata/vectors/view_sponsor_delegation.json's shape.
type viewSponsorDelegationVectorFile struct {
	Note string                        `json:"note"`
	Tx   viewSponsorDelegationTxVector `json:"tx"`
	Body viewSponsorDelegationBody     `json:"body"`
}

// TestViewRendersTheSponsorDelegationVectorsRecordedBody reads
// testdata/vectors/view_sponsor_delegation.json and checks that View
// renders exactly the recorded body: no "inner" key at all (the signer
// contract's own EVMSponsorDelegationEvent does not declare one),
// authorization always present, built a type-4 transaction -- a
// sponsor_delegation ingredient always carries a tuple.
func TestViewRendersTheSponsorDelegationVectorsRecordedBody(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("testdata/vectors/view_sponsor_delegation.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file viewSponsorDelegationVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)

	payload, err := evm.EncodeIntent(file.Tx.txIntent())
	require.NoError(t, err)

	intent := chain.Intent{
		ChainGID: viewChainGID,
		Kind:     evm.ActionSponsorDelegation.Kind(),
		Payload:  payload,
	}

	view, err := (evm.Family{}).View(demoAccount(t), intent)
	require.NoError(t, err)

	require.Equal(t, evm.ActionSponsorDelegation.Kind(), view.Kind)
	require.Equal(t, chain.FormTransaction, view.Form)

	var body viewSponsorDelegationBody

	err = json.Unmarshal(view.Body, &body)
	require.NoError(t, err,
		"View's body is not valid JSON: %v", err)

	require.Equal(t, file.Body, body)
	require.Equal(t, 4, body.Action.Built.Type,
		"sponsor_delegation always carries a tuple and must build type 4")
}
