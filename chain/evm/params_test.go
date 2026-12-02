package evm_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chaintest"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/evm"
)

// TestNewIntentRefusesForeignParams pins the family's one closure over its
// params types. Go has no cross-package sealed types, so the closure is
// NewIntent's own type-assert, and chain.ErrParamsForeign is what answers
// everything else -- a nil interface included, refused the same way rather
// than dereferenced.
func TestNewIntentRefusesForeignParams(t *testing.T) {
	t.Parallel()

	cases := map[string]chain.Params{
		"params of another family": chaintest.ForeignParams(),
		"nil params":               nil,
	}

	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := evm.Family{}.NewIntent(demoChainGID, p)
			require.Error(t, err,
				"NewIntent accepted %s", name)
			require.ErrorIs(t, err, chain.ErrParamsForeign,
				"want chain.ErrParamsForeign, got %v", err)
		})
	}
}

// TestNewIntentRefusesANetworkOutsideEIP155 pins network admission at
// NewIntent: EVM has exactly one address format, so
// Networks(AddressFormatEVM) is the whole admission answer, and every chain
// id outside it is refused before any payload is built. The subtests are
// hostile values, not just the wrong namespace: a missing reference, a wrong
// casing, a non-numeric, a non-canonical and an over-long reference all pass
// or fail different gates (Networks.Contains, caip.ParseChainID, the uint64
// parse), and only walking them all proves the admission is one gate and not
// three half-gates.
func TestNewIntentRefusesANetworkOutsideEIP155(t *testing.T) {
	t.Parallel()

	params := transferParamsFromDemo()

	for name, gid := range map[string]string{
		"another namespace": "bip122:000000000019d6689c085ae165831e93",
		// The decimal reference matters: without the namespace gate, this
		// value passes caip's shape and the uint64 parse and would build an
		// intent for a Bitcoin chain id. The 40-digit twin above cannot
		// prove that -- it dies in the uint64 overflow instead.
		"another namespace, decimal reference": "bip122:1",
		"no reference at all":                  "eip155:",
		"uppercase namespace":                  "EIP155:11155111",
		"non-numeric reference":                "eip155:abc",
		"non-canonical reference":              "eip155:011155111",
		"reference past a second":              "eip155:1:2",
		"reference too long":                   "eip155:12345678901234567890123456789012345678901234567890",
		"reference with a space":               "eip155:11155111 x",
		"namespace only, no colon":             "eip155",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := (evm.Family{}).NewIntent(gid, params)
			require.Error(t, err,
				"NewIntent accepted %q", gid)
			require.ErrorIs(t, err, chain.ErrChainGIDUnsupported,
				"want chain.ErrChainGIDUnsupported for %q, got %v", gid, err)
		})
	}
}

// Deriving the payload chain ID from the wrapper prevents contradictory networks.
func TestNewIntentEncodesTheChainIDFromTheGID(t *testing.T) {
	t.Parallel()

	params := transferParamsFromDemo()

	intent, err := (evm.Family{}).NewIntent(demoChainGID, params)
	require.NoError(t, err,
		"NewIntent refused the family's own params on %q", demoChainGID)

	require.Equal(t, demoChainGID, intent.ChainGID,
		"the intent must carry the chainGID argument through untouched")
	require.Equal(t, evm.ActionTransfer.Kind(), intent.Kind,
		"transfer params must produce a transfer intent")

	decoded, err := evm.DecodeIntent(intent.Payload)
	require.NoError(t, err,
		"the payload NewIntent built does not decode")

	require.Equal(t, uint64(11155111), decoded.ChainID,
		"the payload's chain id must be the reference of %q", demoChainGID)

	// The rest of the payload is the params, verbatim.
	require.Equal(t, params.To, decoded.To)
	require.Equal(t, params.Value, decoded.Value)
	require.Equal(t, params.Payment, decoded.Payment)
}

// transferParamsFromDemo builds the TransferParams form of prepare_test.go's
// demoIntent: the same values, minus the chain id, which NewIntent now takes
// from the chainGID argument.
func transferParamsFromDemo() evm.TransferParams {
	demo := demoIntent()

	return evm.TransferParams{To: demo.To, Value: demo.Value, Payment: demo.Payment}
}

// TestNewIntentBuildsADelegationIntent is TestNewIntentEncodesTheChainIDFromTheGID's
// own equivalence class for DelegationParams: no Payment field exists on
// the params type at all, so the payload NewIntent builds must carry the
// zero-value Payment (no "self" or "sponsored" block), and account_nonce
// alone, verbatim.
func TestNewIntentBuildsADelegationIntent(t *testing.T) {
	t.Parallel()

	params := evm.DelegationParams{AccountNonce: 2}

	intent, err := (evm.Family{}).NewIntent(demoChainGID, params)
	require.NoError(t, err,
		"NewIntent refused the family's own DelegationParams on %q", demoChainGID)

	require.Equal(t, demoChainGID, intent.ChainGID)
	require.Equal(t, evm.ActionDelegation.Kind(), intent.Kind)

	decoded, err := evm.DecodeIntent(intent.Payload)
	require.NoError(t, err,
		"the payload NewIntent built does not decode")

	require.Equal(t, uint64(11155111), decoded.ChainID)
	require.Equal(t, evm.Payment{Self: nil, Sponsored: nil}, decoded.Payment,
		"a delegation payload must carry no payment block at all")
	require.Equal(t, params.AccountNonce, decoded.AccountNonce)
}

// TestDelegationParamsFormIsAlwaysIngredient pins DelegationParams.Form's
// own answer: chain.FormIngredient unconditionally, unlike
// TestTransferParamsFormFollowsThePaymentMode's three siblings, because
// DelegationParams carries no Payment field to switch on -- a revocation
// never becomes a broadcast-ready transaction of its own, regardless of
// AccountNonce.
func TestDelegationParamsFormIsAlwaysIngredient(t *testing.T) {
	t.Parallel()

	require.Equal(t, chain.FormIngredient, evm.DelegationParams{AccountNonce: 0}.Form())
	require.Equal(t, chain.FormIngredient, evm.DelegationParams{AccountNonce: 99}.Form())
}

// TestActionsListsExactlyTheImplementedKinds pins Actions() as the honest,
// closed catalogue and pins the direction that makes it honest: every kind on the
// menu has a concrete params type NewIntent builds an intent from. A caller
// rendering a menu from Actions() offers nothing NewIntent would refuse.
func TestActionsListsExactlyTheImplementedKinds(t *testing.T) {
	t.Parallel()

	want := []protocol.IntentKind{
		evm.ActionTransfer.Kind(),
		evm.ActionERC20Transfer.Kind(),
		evm.ActionERC20Approve.Kind(),
		evm.ActionDelegation.Kind(),
		evm.ActionSponsorEnvelope.Kind(),
		evm.ActionSponsorDelegation.Kind(),
		evm.ActionContractCall.Kind(),
	}

	require.Equal(t, want, (evm.Family{}).Actions())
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

func (foreignKindParams) Family() protocol.Family     { return protocol.FamilyEVM }
func (p foreignKindParams) Kind() protocol.IntentKind { return p.kind }
func (foreignKindParams) Form() chain.Form            { return chain.FormTransaction }

// Check kind before concrete params type: otherwise the wrong sentinel masks
// an unsupported action as foreign params.
func TestNewIntentRefusesAKindOutsideActions(t *testing.T) {
	t.Parallel()

	_, err := (evm.Family{}).NewIntent(demoChainGID, foreignKindParams{kind: "nonce_init"})
	require.Error(t, err,
		"NewIntent accepted a kind Actions() does not declare")
	require.ErrorIs(t, err, chain.ErrKindUnsupported,
		"want chain.ErrKindUnsupported, got %v", err)
}

// For payment-bearing params, a self payment produces
// FormTransaction (a broadcast-ready transaction), a sponsored payment
// FormIngredient (a codec a sponsor's envelope will consume) -- decided by
// the params themselves, before NewIntent ever runs, so a caller's View and
// Assemble agree with it by construction. ERC20TransferParams and
// ERC20ApproveParams share paymentForm with TransferParams, so pinning it
// once here for TransferParams is what proves the shared rule; the other
// two are not independently retested.
func TestTransferParamsFormFollowsThePaymentMode(t *testing.T) {
	t.Parallel()

	self := evm.TransferParams{
		To:    "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
		Value: "1",
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce: 0, GasLimit: 21000, MaxFeePerGas: "1", MaxPriorityFeePerGas: "1",
		}},
	}
	require.Equal(t, chain.FormTransaction, self.Form(),
		"a self payment must produce FormTransaction")

	sponsored := evm.TransferParams{
		To:    "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
		Value: "1",
		Payment: evm.Payment{Sponsored: &evm.SponsoredPayment{
			Sponsor: "0x8B9EfAA487bAf75a37588fa9A1603c10aF5508c2", DelegateNonce: 0,
		}},
	}
	require.Equal(t, chain.FormIngredient, sponsored.Form(),
		"a sponsored payment must produce FormIngredient")
}

// TestERC20TransferParamsBuildTheTokenCall pins ERC20TransferCalldata
// against an independently computed vector: a9059cbb (the
// transfer(address,uint256) selector) followed by the recipient and the
// amount, each left-padded to one 32-byte word -- 68 bytes for a 10 USDC
// transfer (10_000_000, 6 decimals).
func TestERC20TransferParamsBuildTheTokenCall(t *testing.T) {
	t.Parallel()

	amount, ok := new(big.Int).SetString("10000000", 10)
	require.True(t, ok)

	calldata := evm.ERC20TransferCalldata("0x8B9EfAA487bAf75a37588fa9A1603c10aF5508c2", amount)

	want := mustDecodeHex(t,
		"a9059cbb"+
			"0000000000000000000000008b9efaa487baf75a37588fa9a1603c10af5508c2"+
			"0000000000000000000000000000000000000000000000000000000000989680")

	require.True(t, bytes.Equal(want, calldata),
		"calldata\n got %x\nwant %x", calldata, want)
	require.Len(t, calldata, 68,
		"erc20 transfer calldata must be 4 (selector) + 32 (address) + 32 (amount) = 68 bytes")
}

// TestNewIntentRefusesTypedNilParams pins the refusal a bare `p == nil`
// cannot give. An interface holding (*TransferParams)(nil) is not a nil
// interface: its type word is set, so the guard passes it through, and the
// params accessors -- value receivers, like every family's -- dereference
// nothing on the very next line. What a caller is owed there is
// chain.ErrParamsForeign, the same answer any other value this family does
// not own earns; a panic at the construction door is not a refusal, because
// nothing upstream can tell it from a defect in the family itself. One case
// per params type: each is a separate concrete type whose pointer carries
// the same promoted value receivers.
func TestNewIntentRefusesTypedNilParams(t *testing.T) {
	t.Parallel()

	cases := map[string]chain.Params{
		"a typed nil TransferParams pointer":      (*evm.TransferParams)(nil),
		"a typed nil ERC20TransferParams pointer": (*evm.ERC20TransferParams)(nil),
		"a typed nil ERC20ApproveParams pointer":  (*evm.ERC20ApproveParams)(nil),
	}

	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var (
				err error
				//nolint:exhaustruct_v5 // the zero intent is what a refusal returns; only err is read
				intent chain.Intent
			)

			require.NotPanics(t, func() {
				intent, err = evm.Family{}.NewIntent(demoChainGID, p)
			}, "NewIntent panicked on %s instead of refusing it", name)

			require.ErrorIs(t, err, chain.ErrParamsForeign,
				"want chain.ErrParamsForeign, got %v", err)
			require.Empty(t, intent.Payload,
				"a refused params value must build no payload")
		})
	}
}

// TestNewIntentAdmitsASponsoredPayment closes what
// TestNewIntentRefusesSponsoredPaymentInWaveOne used to refuse: a sponsored
// payment answers FormIngredient (chain.Params' own promise, checked before
// NewIntent ever runs) and now builds a payload cleanly for all three
// payment-bearing actions -- Prepare's own checks (a chain's delegate, an
// authorization's own match, the sponsor's own validity) are Prepare's
// business, not NewIntent's, so a sponsored payment naming an unknown
// delegate still mints an intent here; it dies at Prepare instead
// (prepare_test.go's own TestPrepareSponsoredRefusesAnUnknownDelegate).
func TestNewIntentAdmitsASponsoredPayment(t *testing.T) {
	t.Parallel()

	sponsored := evm.Payment{Sponsored: &evm.SponsoredPayment{
		Sponsor:       "0x8B9EfAA487bAf75a37588fa9A1603c10aF5508c2",
		DelegateNonce: 0,
		Authorization: nil,
	}}

	cases := map[string]chain.Params{
		"transfer": evm.TransferParams{
			To: "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", Value: "1", Payment: sponsored,
		},
		"erc20_transfer": evm.ERC20TransferParams{
			Token:  "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238",
			To:     "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
			Amount: "1", Payment: sponsored,
		},
		"erc20_approve": evm.ERC20ApproveParams{
			Token:   "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238",
			Spender: "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
			Amount:  "1", Payment: sponsored,
		},
	}

	for name, params := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, chain.FormIngredient, params.Form(),
				"a sponsored payment must answer FormIngredient")

			intent, err := (evm.Family{}).NewIntent(demoChainGID, params)
			require.NoError(t, err,
				"NewIntent refused a sponsored payment: %v", err)
			require.Equal(t, params.Kind(), intent.Kind)
			require.NotEmpty(t, intent.Payload)

			decoded, err := evm.DecodeIntent(intent.Payload)
			require.NoError(t, err,
				"the payload NewIntent built for a sponsored payment does not decode")
			require.Equal(t, sponsored, decoded.Payment)
		})
	}
}

// TestNewIntentRefusesAnEmptyEnvelopeIngredient closes the one shape
// NewIntent used to mint and its own DecodeIntent then refused: a
// sponsor_envelope or sponsor_delegation carrying no ingredient bytes at
// all. A hub would have persisted that artifact and discovered it only at
// the ceremony. The decode-side guard stays
// (TestDecodeIntentRefusesAnEmptyEnvelopeIngredient, intent_test.go): a
// payload reaching this package from elsewhere never passed through
// NewIntent. L10: deleting checkParamsShape's envelope branch (params.go)
// turns both cases here red.
func TestNewIntentRefusesAnEmptyEnvelopeIngredient(t *testing.T) {
	t.Parallel()

	payment := evm.SelfPayment{
		Nonce: 0, GasLimit: 134816, MaxFeePerGas: "2303209824", MaxPriorityFeePerGas: "50000000",
	}
	to := "0x8B9EfAA487bAf75a37588fa9A1603c10aF5508c2"

	cases := map[string]chain.Params{
		"sponsor_envelope":   evm.SponsorEnvelopeParams{To: to, Ingredient: nil, Payment: payment},
		"sponsor_delegation": evm.SponsorDelegationParams{To: to, Ingredient: nil, Payment: payment},
	}

	for name, params := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			intent, err := evm.NewIntent(demoChainGID, params)
			require.Error(t, err,
				"NewIntent minted an envelope intent its own DecodeIntent refuses")
			require.ErrorIs(t, err, chain.ErrIntentInvalid)
			require.Empty(t, intent.Payload)
		})
	}
}
