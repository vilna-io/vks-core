package bitcoin_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chaintest"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/bitcoin"
)

// tableReferences returns the four chain ids the family's bip122 table
// carries, in the order networks_test.go pins them. A function, not a
// package-level variable, so the test carries no shared state.
func tableReferences() []string {
	return []string{
		"bip122:000000000019d6689c085ae165831e93",
		"bip122:000000000933ea01ad0ee984209779ba",
		"bip122:00000000da84f2bafbbc53dee25a72ae",
		"bip122:00000008819873e925422c1ff0f99f7c",
	}
}

// transferParamsFromVector builds the TransferParams form of the view
// vector's own transfer: the values the rest of this package's tests sign.
func transferParamsFromVector(t *testing.T) bitcoin.TransferParams {
	t.Helper()

	v := loadViewVector(t)

	return bitcoin.TransferParams{
		To:     v.To,
		Amount: v.Amount,
		Inputs: inputsFromVector(v),
		Change: v.Change,
	}
}

// TestNewIntentRefusesForeignParams pins the family's one closure over its
// params type. Go has no cross-package sealed types, so the closure is
// NewIntent's own type-assert to TransferParams, and chain.ErrParamsForeign
// is what answers everything else -- a nil interface included, refused the
// same way rather than dereferenced.
func TestNewIntentRefusesForeignParams(t *testing.T) {
	t.Parallel()

	cases := map[string]chain.Params{
		"params of another family": chaintest.ForeignParams(),
		"nil params":               nil,
	}

	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := (bitcoin.Family{}).NewIntent(tableReferences()[0], p)
			require.Error(t, err,
				"NewIntent accepted %s", name)
			require.ErrorIs(t, err, chain.ErrParamsForeign,
				"want chain.ErrParamsForeign, got %v", err)
		})
	}
}

// NewIntent admits the family network table; it has no account format to narrow
// that set. Format-specific admission happens when resolving or preparing.
func TestNewIntentAdmitsEveryTableReference(t *testing.T) {
	t.Parallel()

	params := transferParamsFromVector(t)

	for _, gid := range tableReferences() {
		t.Run(gid, func(t *testing.T) {
			t.Parallel()

			intent, err := (bitcoin.Family{}).NewIntent(gid, params)
			require.NoError(t, err, "NewIntent refused a reference its own table carries")
			require.Equal(t, gid, intent.ChainGID)
			require.Equal(t, bitcoin.ActionTransfer.Kind(), intent.Kind)
			require.NotEmpty(t, intent.Payload)
		})
	}
}

// TestNewIntentRefusesAChainGIDOutsideTheTable walks the refusals: an
// unknown reference, another namespace, a malformed CAIP-2 string and a
// namespace-only id are all chain.ErrChainGIDUnsupported before any payload
// exists.
func TestNewIntentRefusesAChainGIDOutsideTheTable(t *testing.T) {
	t.Parallel()

	params := transferParamsFromVector(t)

	for name, gid := range map[string]string{
		"unknown reference":           "bip122:00000000000000000000000000000000",
		"another namespace":           "eip155:11155111",
		"uppercase namespace":         "BIP122:000000000019d6689c085ae165831e93",
		"namespace only, no colon":    "bip122",
		"reference over the CAIP cap": "bip122:000000000019d6689c085ae165831e93f",
		"empty string":                "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := (bitcoin.Family{}).NewIntent(gid, params)
			require.Error(t, err, "NewIntent accepted %q", gid)
			require.ErrorIs(t, err, chain.ErrChainGIDUnsupported,
				"want chain.ErrChainGIDUnsupported for %q, got %v", gid, err)
		})
	}
}

// Bitcoin's BIP-143 sighash carries no network marker. The chain ID belongs
// only to the wrapper, leaving the canonical payload equal to the encoded params.
func TestNewIntentEncodesTheParamsVerbatim(t *testing.T) {
	t.Parallel()

	params := transferParamsFromVector(t)

	intent, err := (bitcoin.Family{}).NewIntent(tableReferences()[2], params)
	require.NoError(t, err,
		"NewIntent refused the family's own params on %q", tableReferences()[2])

	decoded, err := bitcoin.DecodeIntent(intent.Payload)
	require.NoError(t, err,
		"the payload NewIntent built does not decode")

	require.Len(t, decoded.Inputs, len(params.Inputs))
	require.Equal(t, params.To, decoded.To)
	require.Equal(t, params.Amount, decoded.Amount)
	require.Equal(t, params.Change, decoded.Change)

	// The round trip through EncodeIntent lands on the same bytes the
	// package's own encoding tests pin for these values.
	encoded, err := bitcoin.EncodeIntent(decoded)
	require.NoError(t, err)
	require.True(t, bytes.Equal(intent.Payload, encoded),
		"NewIntent's payload is not the canonical encoding of the params it carried")
}

// TestNewIntentRefusesDuplicateOutpoints pins the construction door of the
// distinctness rule: one outpoint may appear once in the params, whatever
// hex case each spelling carries. The decoded-hash check at the payload
// layer (validateInputs) stays the authoritative one for intents that
// arrive as bytes; this check keeps a caller building through NewIntent
// from encoding an intent no signer would sign.
func TestNewIntentRefusesDuplicateOutpoints(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		respell func([]bitcoin.Input)
	}{
		{
			name:    "same outpoint listed twice",
			respell: func(inputs []bitcoin.Input) { inputs[1] = inputs[0] },
		},
		{
			name: "same txid in upper- and lowercase hex",
			respell: func(inputs []bitcoin.Input) {
				inputs[1] = inputs[0]
				inputs[1].TxID = strings.ToUpper(inputs[1].TxID)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			params := transferParamsFromVector(t)
			tc.respell(params.Inputs)

			_, err := (bitcoin.Family{}).NewIntent(tableReferences()[2], params)
			require.Error(t, err, "NewIntent encoded params spending one outpoint twice")
			require.ErrorIs(t, err, chain.ErrIntentInvalid)
		})
	}
}

// TestNewIntentRefusesMoreThanMaxInputs pins the construction door of the
// ceremony bound: an input is an MPC signing round, and params that order
// more than maxInputs of them are refused before a payload is encoded. The
// payload-layer boundary is TestHostileInputCountIsBounded's.
func TestNewIntentRefusesMoreThanMaxInputs(t *testing.T) {
	t.Parallel()

	vector := loadViewVector(t)
	ownScript := mustDecodeHex(vector.Inputs[0].ScriptPubKeyHex)

	// maxInputs of chain/bitcoin, restated: the test is what pins the
	// refusal at one past it.
	const maxInputs = 500

	inputs := make([]bitcoin.Input, maxInputs+1)
	for i := range inputs {
		inputs[i] = bitcoin.Input{
			TxID:         fmt.Sprintf("%064x", i+1),
			Vout:         0,
			Amount:       10000,
			ScriptPubKey: ownScript,
		}
	}

	params := bitcoin.TransferParams{
		To:     vector.To,
		Amount: uint64(len(inputs)) * 9000,
		Inputs: inputs,
		Change: 0,
	}

	_, err := (bitcoin.Family{}).NewIntent(tableReferences()[2], params)
	require.Error(t, err, "NewIntent encoded 501 inputs")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestActionsListSupportedKinds pins the closed action catalogue.
func TestActionsListSupportedKinds(t *testing.T) {
	t.Parallel()

	require.Equal(
		t,
		[]protocol.IntentKind{bitcoin.ActionTransfer.Kind(), bitcoin.ActionTransaction.Kind()},
		(bitcoin.Family{}).Actions(),
	)
}

// foreignKindParams belongs to THIS family -- unlike chaintest.ForeignParams,
// which belongs to none -- but names a kind Actions() does not declare. It
// exists to prove NewIntent's admission check reads Actions(), not merely
// that its own params type is closed (TestNewIntentRefusesForeignParams'
// job, a distinct check): a foreign-family value would let the type-assert
// refuse it before Kind is ever read, proving nothing about Actions().
type foreignKindParams struct {
	kind protocol.IntentKind
}

func (foreignKindParams) Family() protocol.Family     { return protocol.FamilyBitcoin }
func (p foreignKindParams) Kind() protocol.IntentKind { return p.kind }
func (foreignKindParams) Form() chain.Form            { return chain.FormTransaction }

// TestNewIntentRefusesAKindOutsideActions pins the refusal order the doc
// comment on NewIntent names: a kind outside Actions() is refused with
// chain.ErrKindUnsupported even though its Family() is this family's own,
// which only the Family-then-Kind order (params.go) makes possible.
func TestNewIntentRefusesAKindOutsideActions(t *testing.T) {
	t.Parallel()

	_, err := (bitcoin.Family{}).NewIntent(tableReferences()[0], foreignKindParams{kind: "nonce_init"})
	require.Error(t, err,
		"NewIntent accepted a kind Actions() does not declare")
	require.ErrorIs(t, err, chain.ErrKindUnsupported,
		"want chain.ErrKindUnsupported, got %v", err)
}

// TestNewIntentRefusesTypedNilParams pins the refusal a bare `p == nil`
// cannot give. An interface holding (*TransferParams)(nil) is not a nil
// interface: its type word is set, so the guard passes it through, and
// TransferParams' accessors -- value receivers -- dereference nothing on
// the very next line. What a caller is owed there is
// chain.ErrParamsForeign, the same answer any other value this family does
// not own earns; a panic at the construction door is not a refusal, because
// nothing upstream can tell it from a defect in the family itself.
func TestNewIntentRefusesTypedNilParams(t *testing.T) {
	t.Parallel()

	var (
		err error
		//nolint:exhaustruct_v5 // the zero intent is what a refusal returns; only err is read
		intent chain.Intent
	)

	require.NotPanics(t, func() {
		intent, err = (bitcoin.Family{}).NewIntent(tableReferences()[0], (*bitcoin.TransferParams)(nil))
	}, "NewIntent panicked on a typed nil TransferParams pointer instead of refusing it")

	require.ErrorIs(t, err, chain.ErrParamsForeign,
		"want chain.ErrParamsForeign, got %v", err)
	require.Empty(t, intent.Payload,
		"a refused params value must build no payload")
}
