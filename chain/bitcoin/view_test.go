package bitcoin_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/bitcoin"
)

// vectorInput is one utxo row of view.json's top-level input list -- the
// payload's own field names, not the view body's.
type vectorInput struct {
	TxID            string `json:"txid"`
	Vout            uint32 `json:"vout"`
	Amount          uint64 `json:"amount_sat"`
	ScriptPubKeyHex string `json:"script_pub_key_hex"`
}

// vectorBodyInput mirrors the bitcoin member's BitcoinTransactionViewInput
// (view.go's unexported bitcoinTransactionViewInput). chain.View.Body is
// deliberately opaque bytes, so this file defines its own mirror to decode
// into, the way every vector reader in this module does.
type vectorBodyInput struct {
	TxID         string `json:"txid"`
	Vout         uint32 `json:"vout"`
	Amount       string `json:"amount"`
	ScriptPubKey string `json:"script_pubkey"`
	Sequence     uint32 `json:"sequence"`
}

// vectorBodyOutput mirrors BitcoinTransactionViewOutput.
type vectorBodyOutput struct {
	Address      *string `json:"address"`
	Amount       string  `json:"amount"`
	ScriptPubKey string  `json:"script_pubkey"`
}

// vectorBody mirrors the bitcoin member of the signer contract's
// TransactionView union (BitcoinTransactionView, contract 0.8.0) -- the
// JSON shape bitcoin.View's Body renders.
type vectorBody struct {
	Family  string           `json:"family"`
	Network string           `json:"network"`
	Action  vectorActionBody `json:"action"`
}

type vectorActionBody struct {
	Kind     string             `json:"kind"`
	Version  int32              `json:"version"`
	LockTime uint32             `json:"lock_time"`
	Inputs   []vectorBodyInput  `json:"inputs"`
	Outputs  []vectorBodyOutput `json:"outputs"`
	Fee      string             `json:"fee"`
	Vsize    int                `json:"vsize"`
}

type viewVector struct {
	Note         string        `json:"note"`
	ChainGID     string        `json:"chain_gid"`
	PublicKeyHex string        `json:"public_key_hex"`
	Inputs       []vectorInput `json:"inputs"`
	To           string        `json:"to"`
	Amount       uint64        `json:"amount_sat"`
	Change       uint64        `json:"change_sat"`
	Body         vectorBody    `json:"body"`
}

func loadViewVector(t *testing.T) viewVector {
	t.Helper()

	raw, err := os.ReadFile("testdata/vectors/view.json")
	require.NoError(t, err)

	var v viewVector
	require.NoError(t, json.Unmarshal(raw, &v))

	return v
}

// viewIntent assembles a chain.Intent out of a view vector. amount and
// change override the vector's, so the hostile cases can reuse the
// fixture.
func viewIntent(t *testing.T, v viewVector, kind protocol.IntentKind, amount, change uint64) chain.Intent {
	t.Helper()

	payload, err := bitcoin.EncodeIntent(bitcoin.TxIntent{
		Inputs: inputsFromVector(v),
		To:     v.To,
		Amount: amount,
		Change: change,
	})
	require.NoError(t, err)

	return chain.Intent{ChainGID: v.ChainGID, Kind: kind, Payload: payload}
}

func inputsFromVector(v viewVector) []bitcoin.Input {
	inputs := make([]bitcoin.Input, 0, len(v.Inputs))
	for _, in := range v.Inputs {
		inputs = append(inputs, bitcoin.Input{
			TxID:         in.TxID,
			Vout:         in.Vout,
			Amount:       in.Amount,
			ScriptPubKey: mustDecodeHex(in.ScriptPubKeyHex),
		})
	}

	return inputs
}

// viewAccount is the account the view vector's inputs belong to: key G as a
// p2wpkh-testnet account, whose P2WPKH script is the vector inputs'
// scriptPubKey. Tests that check a refusal mutate the intent, not the
// account.
func viewAccount(t *testing.T) chain.Account {
	t.Helper()

	return gAccount(t, protocol.AddressFormatP2WPKHTestnet)
}

// TestViewMatchesTheVector reads testdata/vectors/view.json and checks that
// View renders exactly the recorded family, inputs, outputs, fee and
// network for the recorded transaction. Without this test the vector file
// is a comment nobody checks, not a check.
func TestViewMatchesTheVector(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)

	view, err := (bitcoin.Family{}).View(
		viewAccount(t),
		viewIntent(t, v, bitcoin.ActionTransfer.Kind(), v.Amount, v.Change))
	require.NoError(t, err)

	require.Equal(t, bitcoin.ActionTransfer.Kind(), view.Kind)
	require.Equal(t, chain.FormTransaction, view.Form)

	var body vectorBody

	err = json.Unmarshal(view.Body, &body)
	require.NoError(t, err, "View's body is not valid JSON: %v", err)

	require.Equal(t, v.Body, body)
}

// TestViewVsizeMatchesVirtualSize pins that the vsize field View's Body
// carries is exactly VirtualSize's answer for the same intent and format --
// the same number validateFeeRate's relay-fee floor already used deciding
// whether Prepare would sign it, for both input kinds this family serves.
// A view that showed a different number would let a manager approve a fee
// rate that was never actually checked.
func TestViewVsizeMatchesVirtualSize(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		format protocol.AddressFormat
	}{
		{name: "P2WPKH", format: protocol.AddressFormatP2WPKHTestnet},
		{name: "P2SH-P2WPKH", format: protocol.AddressFormatP2SHTestnet},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			v := loadViewVector(t)
			account := gAccount(t, tc.format)

			ownScript, err := bitcoin.ScriptPubKeyOf(account)
			require.NoError(t, err)

			inputs := inputsFromVector(v)
			for i := range inputs {
				inputs[i].ScriptPubKey = ownScript
			}

			txIntent := bitcoin.TxIntent{
				Inputs: inputs,
				To:     v.To,
				Amount: v.Amount,
				Change: v.Change,
			}

			payload, err := bitcoin.EncodeIntent(txIntent)
			require.NoError(t, err)

			intent := chain.Intent{ChainGID: v.ChainGID, Kind: bitcoin.ActionTransfer.Kind(), Payload: payload}

			view, err := (bitcoin.Family{}).View(account, intent)
			require.NoError(t, err)

			var body vectorBody

			require.NoError(t, json.Unmarshal(view.Body, &body))

			want := bitcoin.VirtualSize(txIntent, tc.format)
			require.Positive(t, want, "the fixture must produce a real size estimate")
			require.Equal(t, want, body.Action.Vsize)
		})
	}
}

// Displayed digests must equal the plan that will actually be signed.
func TestViewDigestsEqualThePlan(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)
	intent := viewIntent(t, v, bitcoin.ActionTransfer.Kind(), v.Amount, v.Change)
	acc := viewAccount(t)

	plan, err := bitcoin.Prepare(acc, intent)
	require.NoError(t, err)

	view, err := (bitcoin.Family{}).View(acc, intent)
	require.NoError(t, err)

	require.Len(t, view.Digests, len(plan.Requests))

	for i, request := range plan.Requests {
		require.True(t, bytes.Equal(view.Digests[i], request.Message),
			"digest %d does not match the plan's request %d message", i, request.Index)
	}
}

// TestViewOutputsHaveNoChangeEntryWithoutChange pins that the outputs list
// carries the recipient alone when the intent leaves no change: Body's
// outputs list has exactly one member, not a change entry padded to zero.
func TestViewOutputsHaveNoChangeEntryWithoutChange(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)

	view, err := (bitcoin.Family{}).View(
		viewAccount(t),
		viewIntent(t, v, bitcoin.ActionTransfer.Kind(), v.Amount, 0))
	require.NoError(t, err)

	var body vectorBody

	require.NoError(t, json.Unmarshal(view.Body, &body))
	require.Len(t, body.Action.Outputs, 1)
	require.NotNil(t, body.Action.Outputs[0].Address)
	require.Equal(t, v.To, *body.Action.Outputs[0].Address)
}

func TestViewRefusesForeignInput(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)

	foreign := v
	foreign.Inputs = v.Inputs
	foreign.Inputs[0].ScriptPubKeyHex = "0014ffffffffffffffffffffffffffffffffffffffff"

	_, err := (bitcoin.Family{}).View(
		viewAccount(t),
		viewIntent(t, foreign, bitcoin.ActionTransfer.Kind(), v.Amount, v.Change))
	require.ErrorIs(t, err, chain.ErrInputForeign)
}

// TestViewRefusesInputsOfTheOtherSegWitFormOfTheSameKey pins the
// manager-facing half of input ownership by account format: both scripts
// below derive from the account's own key, but only the account's format
// names which one is its output. A view must refuse the other form, not
// render a transfer the account cannot spend.
func TestViewRefusesInputsOfTheOtherSegWitFormOfTheSameKey(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)

	otherForm := v
	otherForm.Inputs = v.Inputs
	otherForm.Inputs[1].ScriptPubKeyHex = "a914bcfeb728b584253d5f3f70bcb780e9ef218a68f487"

	_, err := (bitcoin.Family{}).View(
		viewAccount(t),
		viewIntent(t, otherForm, bitcoin.ActionTransfer.Kind(), v.Amount, v.Change))
	require.ErrorIs(t, err, chain.ErrInputForeign)
}

func TestViewRefusesZeroFee(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)

	// 150000 + 250000 == 300000 + 100000: the fee works out to zero.
	_, err := (bitcoin.Family{}).View(
		viewAccount(t),
		viewIntent(t, v, bitcoin.ActionTransfer.Kind(), 300000, 100000))
	require.ErrorIs(t, err, bitcoin.ErrFeeInvalid)
}

func TestViewRefusesInputsBelowOutputs(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)

	// Inputs 400000 < amount 300000 + change 150000.
	_, err := (bitcoin.Family{}).View(
		viewAccount(t),
		viewIntent(t, v, bitcoin.ActionTransfer.Kind(), 300000, 150000))
	require.ErrorIs(t, err, bitcoin.ErrFeeInvalid)
}

func TestViewRefusesDustRecipient(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)

	// A P2WPKH output is dust below 294 sat.
	_, err := (bitcoin.Family{}).View(
		viewAccount(t),
		viewIntent(t, v, bitcoin.ActionTransfer.Kind(), 100, v.Change))
	require.ErrorIs(t, err, bitcoin.ErrDustOutput)
}

func TestViewRefusesDustChange(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)

	_, err := (bitcoin.Family{}).View(
		viewAccount(t),
		viewIntent(t, v, bitcoin.ActionTransfer.Kind(), 300000, 100))
	require.ErrorIs(t, err, bitcoin.ErrDustOutput)
}

func TestViewRefusesMainnetRecipientOnTestnet(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)

	mainnet := v
	mainnet.To = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"

	_, err := (bitcoin.Family{}).View(
		viewAccount(t),
		viewIntent(t, mainnet, bitcoin.ActionTransfer.Kind(), v.Amount, v.Change))
	require.ErrorIs(t, err, chain.ErrRecipientInvalid)
}

func TestViewRefusesNonHexTxID(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)

	bad := v
	bad.Inputs = v.Inputs
	bad.Inputs[0].TxID = "zz907925d2ebe48765103e6845c06f1f1bb4f11335e59719cf0450d0d35d9b4a"

	_, err := (bitcoin.Family{}).View(
		viewAccount(t),
		viewIntent(t, bad, bitcoin.ActionTransfer.Kind(), v.Amount, v.Change))
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

func TestViewRefusesShortTxID(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)

	bad := v
	bad.Inputs = v.Inputs
	bad.Inputs[0].TxID = "8f907925"

	_, err := (bitcoin.Family{}).View(
		viewAccount(t),
		viewIntent(t, bad, bitcoin.ActionTransfer.Kind(), v.Amount, v.Change))
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestViewRefusesAKindOutsideTransfer mirrors rebuildIntent's Kind guard:
// Bitcoin implements no kind but transfer, and View must refuse exactly
// what the signing path would refuse, so an operator is never shown a view
// of a transaction that could not reach a digest.
func TestViewRefusesAKindOutsideTransfer(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)

	_, err := (bitcoin.Family{}).View(
		viewAccount(t),
		viewIntent(t, v, protocol.IntentKind("nonce_init"), v.Amount, v.Change))
	require.ErrorIs(t, err, chain.ErrKindUnsupported)
}

func TestViewRefusesZeroAmount(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)

	_, err := (bitcoin.Family{}).View(
		viewAccount(t),
		viewIntent(t, v, bitcoin.ActionTransfer.Kind(), 0, v.Change))
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

func TestViewRefusesEmptyInputs(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)

	payload, err := bitcoin.EncodeIntent(bitcoin.TxIntent{
		Inputs: nil,
		To:     v.To,
		Amount: v.Amount,
		Change: 0,
	})
	require.NoError(t, err)

	_, err = (bitcoin.Family{}).View(
		viewAccount(t),
		chain.Intent{ChainGID: v.ChainGID, Kind: bitcoin.ActionTransfer.Kind(), Payload: payload})
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

func TestViewRefusesUnknownChainGID(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)

	intent := viewIntent(t, v, bitcoin.ActionTransfer.Kind(), v.Amount, v.Change)
	intent.ChainGID = "bip122:00000000000000000000000000000000"

	_, err := (bitcoin.Family{}).View(viewAccount(t), intent)
	require.ErrorIs(t, err, chain.ErrChainGIDUnsupported)
}

// Both resolution and direct preparation must reject a network outside the
// account format's network set before attempting recipient validation.
func TestPrepareRefusesAMainnetReferenceForATestnetAccount(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)

	intent := viewIntent(t, v, bitcoin.ActionTransfer.Kind(), v.Amount, v.Change)
	intent.ChainGID = "bip122:000000000019d6689c085ae165831e93" // mainnet genesis

	_, err := setForBitcoin().Resolve(viewAccount(t), intent.ChainGID)
	require.ErrorIs(t, err, chain.ErrChainGIDUnsupported,
		"a mainnet reference must not resolve for a p2wpkh-testnet account")

	_, prepErr := bitcoin.Prepare(viewAccount(t), intent)
	require.ErrorIs(t, prepErr, chain.ErrChainGIDUnsupported,
		"Prepare answered a mainnet chain id for a testnet-format account with anything but the admission refusal")
}
