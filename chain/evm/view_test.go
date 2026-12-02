package evm_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-core/chain/evm"
)

// vectorUint64 parses one of the vector files' decimal-string int64 fields
// back into the domain's uint64. The vector literals mirror what the writer
// renders, so a parse failure is a malformed vector file, never live input;
// panicking keeps the txIntent helpers' signatures unchanged. It lives in
// this file, the package's first vector-reader, and serves every reader:
// the seven files that parse vector fields (view_*, envelope, handleops,
// authorization tests) share this one definition.
func vectorUint64(value string) uint64 {
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		panic(fmt.Sprintf("vector field %q is not a decimal uint64: %v", value, err))
	}

	return parsed
}

// viewChainGID is the CAIP-2 chain id testdata/vectors/view.json's fixture
// uses -- Sepolia, the same network every other vector in this package
// pins.
const viewChainGID = "eip155:11155111"

// viewTxVector is the subset of evm.TxIntent testdata/vectors/view.json
// records for its one wave-1 case (erc20_transfer, self payment), in the
// vector's own field names.
type viewTxVector struct {
	ChainID              string `json:"chain_id"`
	Token                string `json:"token"`
	To                   string `json:"to"`
	Amount               string `json:"amount"`
	Nonce                string `json:"nonce"`
	GasLimit             string `json:"gas_limit"`
	MaxFeePerGas         string `json:"max_fee_per_gas"`
	MaxPriorityFeePerGas string `json:"max_priority_fee_per_gas"`
}

func (v viewTxVector) txIntent() evm.TxIntent {
	return evm.TxIntent{
		ChainID: vectorUint64(v.ChainID),
		Action:  evm.ActionERC20Transfer,
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce:                vectorUint64(v.Nonce),
			GasLimit:             vectorUint64(v.GasLimit),
			MaxFeePerGas:         v.MaxFeePerGas,
			MaxPriorityFeePerGas: v.MaxPriorityFeePerGas,
		}},
		Token:  v.Token,
		To:     v.To,
		Amount: v.Amount,
	}
}

// viewPaymentBody, viewEventBody, viewBuiltBody and viewActionBody mirror
// view.go's unexported evmSelfPaymentView, evmERC20TransferEventView,
// evmBuiltTxView and evmActionView for this file's one fixed case:
// chain.View.Body is deliberately opaque bytes, so a test that needs to
// decode it defines its own mirror, the way chain/tron's view_test.go's
// viewBody mirrors tronTransactionView.
type viewPaymentBody struct {
	Mode                 string `json:"mode"`
	Nonce                string `json:"nonce"`
	GasLimit             string `json:"gas_limit"`
	MaxFeePerGas         string `json:"max_fee_per_gas"`
	MaxPriorityFeePerGas string `json:"max_priority_fee_per_gas"`
}

type viewEventBody struct {
	Token  string `json:"token"`
	To     string `json:"to"`
	Amount string `json:"amount"`
}

type viewBuiltBody struct {
	Type                 int              `json:"type"`
	To                   string           `json:"to"`
	Value                string           `json:"value"`
	Calldata             string           `json:"calldata"`
	Nonce                string           `json:"nonce"`
	GasLimit             string           `json:"gas_limit"`
	MaxFeePerGas         string           `json:"max_fee_per_gas"`
	MaxPriorityFeePerGas string           `json:"max_priority_fee_per_gas"`
	AuthorizationList    []map[string]any `json:"authorization_list"`
}

type viewActionBody struct {
	Kind    string          `json:"kind"`
	ChainID string          `json:"chain_id"`
	Payment viewPaymentBody `json:"payment"`
	Event   viewEventBody   `json:"event"`
	Built   viewBuiltBody   `json:"built"`
}

type viewBody struct {
	Family string         `json:"family"`
	Action viewActionBody `json:"action"`
}

// viewVectorFile mirrors testdata/vectors/view.json's shape.
type viewVectorFile struct {
	Note string       `json:"note"`
	Tx   viewTxVector `json:"tx"`
	Body viewBody     `json:"body"`
}

// Compare rendered objects with the recorded view. Byte-exact regeneration
// is checked separately by TestVectorFilesRegenerateByteForByte.
func TestViewRendersTheVectorsRecordedBody(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("testdata/vectors/view.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file viewVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)

	payload, err := evm.EncodeIntent(file.Tx.txIntent())
	require.NoError(t, err)

	intent := chain.Intent{
		ChainGID: viewChainGID,
		Kind:     evm.ActionERC20Transfer.Kind(),
		Payload:  payload,
	}

	view, err := (evm.Family{}).View(demoAccount(t), intent)
	require.NoError(t, err)

	require.Equal(t, evm.ActionERC20Transfer.Kind(), view.Kind)
	require.Equal(t, chain.FormTransaction, view.Form)

	var body viewBody

	err = json.Unmarshal(view.Body, &body)
	require.NoError(t, err,
		"View's body is not valid JSON: %v", err)

	require.Equal(t, file.Body, body)
}

// Displayed digests must equal the plan that will actually be signed.
func TestViewDigestsEqualThePlan(t *testing.T) {
	t.Parallel()

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)

	intent := wireIntent(payload)
	acc := demoAccount(t)

	plan, err := evm.Prepare(acc, intent)
	require.NoError(t, err)

	view, err := (evm.Family{}).View(acc, intent)
	require.NoError(t, err)

	require.Len(t, view.Digests, len(plan.Requests))

	for i, request := range plan.Requests {
		require.True(t, bytes.Equal(view.Digests[i], request.Message),
			"digest %d does not match the plan's request %d message", i, request.Index)
	}
}

// TestViewRendersInt64FieldsAsExactDecimalStrings: the contracts carry the
// EVM int64 fields as decimal strings precisely because a JSON number
// cannot hold them past 2^53 (2026-09-15 debts triage, item B) -- the
// rounding happens in the JS reader's parse, not in Go's marshal, which
// writes uint64 digits exactly; that is why the guard below asserts
// STRINGNESS, not digit spelling: a revert to a uint64 field would emit
// the exact literal "nonce":9007199254740993 (fine for Go, silently
// rounded for the manager's browser), and the NotContains is what goes
// red. The values here are 2^53+1 and 2^53+3 -- inside the double's
// integer range they are not.
func TestViewRendersInt64FieldsAsExactDecimalStrings(t *testing.T) {
	t.Parallel()

	payload, err := evm.EncodeIntent(evm.TxIntent{
		ChainID: 11155111, // Sepolia: demoAccount pins it; magnitude lives in nonce and gas below
		Action:  evm.ActionTransfer,
		To:      "0x1111111111111111111111111111111111111111",
		Value:   "1000000000000000000",
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce:        9007199254740993,
			GasLimit:     9007199254740995,
			MaxFeePerGas: "30000000000", MaxPriorityFeePerGas: "1000000000",
		}},
	})
	require.NoError(t, err)

	intent := chain.Intent{
		ChainGID: viewChainGID,
		Kind:     evm.ActionTransfer.Kind(),
		Payload:  payload,
	}

	view, err := (evm.Family{}).View(demoAccount(t), intent)
	require.NoError(t, err)

	body := string(view.Body)
	require.Contains(t, body, `"chain_id":"11155111"`,
		"chain_id rides as a decimal string even in the safe range -- always a string")
	require.Contains(t, body, `"nonce":"9007199254740993"`)
	require.Contains(t, body, `"gas_limit":"9007199254740995"`)
	require.NotContains(t, body, `"nonce":9007199254740993`,
		"a numeric literal is the stringness regression: exact for Go, rounded in the manager's browser")
}
