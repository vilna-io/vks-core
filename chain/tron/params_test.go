package tron_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chaintest"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/tron"
)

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

			_, err := (tron.Family{}).NewIntent(demoChainGID, p)
			require.Error(t, err,
				"NewIntent accepted %s", name)
			require.ErrorIs(t, err, chain.ErrParamsForeign,
				"want chain.ErrParamsForeign, got %v", err)
		})
	}
}

// Reject unknown references and foreign namespaces before building a payload.
func TestNewIntentRefusesAnUnknownTronReference(t *testing.T) {
	t.Parallel()

	params := transferParamsFromDemo()

	for name, gid := range map[string]string{
		"unknown decimal reference": "tron:1",
		"mutated mainnet reference": "tron:728126428x",
		"no reference at all":       "tron:",
		"another namespace":         "eip155:11155111",
		"uppercase namespace":       "TRON:3448148188",
		"namespace only, no colon":  "tron",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := (tron.Family{}).NewIntent(gid, params)
			require.Error(t, err,
				"NewIntent accepted %q", gid)
			require.ErrorIs(t, err, chain.ErrChainGIDUnsupported,
				"want chain.ErrChainGIDUnsupported for %q, got %v", gid, err)
		})
	}
}

// Tron raw_data carries no chain ID; the wrapper must not alter payload bytes.
func TestNewIntentEncodesTheParamsVerbatim(t *testing.T) {
	t.Parallel()

	params := transferParamsFromDemo()

	intent, err := (tron.Family{}).NewIntent(demoChainGID, params)
	require.NoError(t, err,
		"NewIntent refused the family's own params on %q", demoChainGID)

	require.Equal(t, demoChainGID, intent.ChainGID,
		"the intent must carry the chainGID argument through untouched")
	require.Equal(t, tron.ActionTransfer.Kind(), intent.Kind,
		"transfer params must produce a transfer intent")

	decoded, err := tron.DecodeIntent(intent.Payload)
	require.NoError(t, err,
		"the payload NewIntent built does not decode")

	// Every field is the params, verbatim. RefBlockBytes and RefBlockHash
	// compare by bytes rather than with require.Equal: the params may carry
	// a nil slice where the canonical decoder hands back an empty one, and
	// the payload round-trip is about the bytes, not which empty spelling
	// survived.
	require.Equal(t, params.To, decoded.To)
	require.Equal(t, params.Amount, decoded.Amount)
	require.True(t, bytes.Equal(params.RefBlockBytes, decoded.RefBlockBytes),
		"payload RefBlockBytes = %v, want the params' %v", decoded.RefBlockBytes, params.RefBlockBytes)
	require.True(t, bytes.Equal(params.RefBlockHash, decoded.RefBlockHash),
		"payload RefBlockHash = %v, want the params' %v", decoded.RefBlockHash, params.RefBlockHash)
	require.Equal(t, params.TimestampUnixMs, decoded.TimestampUnixMs)
	require.Equal(t, params.ExpirationUnixMs, decoded.ExpirationUnixMs)

	// The round trip through EncodeIntent lands on the same bytes the
	// package's own encoding tests pin for these values.
	encoded, err := tron.EncodeIntent(decoded)
	require.NoError(t, err)
	require.True(t, bytes.Equal(intent.Payload, encoded),
		"NewIntent's payload is not the canonical encoding of the params it carried")
}

// transferParamsFromDemo builds the TransferParams form of intent_test.go's
// demoIntent: the same values the rest of this package's tests sign. The
// conversion type-checks the layout identity between the params and the
// payload intent they encode into.
func transferParamsFromDemo() tron.TransferParams {
	return tron.TransferParams(demoIntent())
}

// TestActionsListCatalogue pins Actions() as the honest, closed
// catalogue this family accepts from NewIntent: one member, the Action this
// package mints.
func TestActionsListCatalogue(t *testing.T) {
	t.Parallel()

	require.Equal(
		t,
		[]protocol.IntentKind{
			tron.ActionTransfer.Kind(),
			tron.ActionTRC20Transfer.Kind(),
			tron.ActionAccountCreate.Kind(),
			tron.ActionStake.Kind(),
			tron.ActionDelegateResource.Kind(),
			tron.ActionUndelegateResource.Kind(),
			tron.ActionUnstake.Kind(),
			tron.ActionWithdrawUnstaked.Kind(),
			tron.ActionContractCall.Kind(),
		},
		(tron.Family{}).Actions(),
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

func (foreignKindParams) Family() protocol.Family     { return protocol.FamilyTron }
func (p foreignKindParams) Kind() protocol.IntentKind { return p.kind }
func (foreignKindParams) Form() chain.Form            { return chain.FormTransaction }

// TestNewIntentRefusesAKindOutsideActions pins the refusal order the doc
// comment on NewIntent names: a kind outside Actions() is refused with
// chain.ErrKindUnsupported even though its Family() is this family's own,
// which only the Family-then-Kind order (params.go) makes possible.
func TestNewIntentRefusesAKindOutsideActions(t *testing.T) {
	t.Parallel()

	_, err := (tron.Family{}).NewIntent(demoChainGID, foreignKindParams{kind: "nonce_init"})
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
		intent, err = (tron.Family{}).NewIntent(demoChainGID, (*tron.TransferParams)(nil))
	}, "NewIntent panicked on a typed nil TransferParams pointer instead of refusing it")

	require.ErrorIs(t, err, chain.ErrParamsForeign,
		"want chain.ErrParamsForeign, got %v", err)
	require.Empty(t, intent.Payload,
		"a refused params value must build no payload")
}
