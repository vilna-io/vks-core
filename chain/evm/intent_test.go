package evm_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-core/chain/evm"
)

// notATxIntentVersion is a TxIntent wire version DecodeIntent must never
// accept.
const notATxIntentVersion = 999

// selfPaymentFixture is the SelfPayment every self-mode round-trip case in
// this file shares, so the field under test is the action's own, not the
// payment's.
func selfPaymentFixture() evm.Payment {
	return evm.Payment{Self: &evm.SelfPayment{
		Nonce:                7,
		GasLimit:             60000,
		MaxFeePerGas:         "30000000000",
		MaxPriorityFeePerGas: "1000000000",
	}}
}

// sponsoredPaymentFixture is this file's one SponsoredPayment fixture, with
// an authorization attached: encodePayment's hasAuthorization tag has two
// branches, and every self-mode/sponsored-mode round-trip pair in this file
// exercises both mode tags, but only this fixture exercises the
// authorization arm.
func sponsoredPaymentFixture() evm.Payment {
	return evm.Payment{Sponsored: &evm.SponsoredPayment{
		Sponsor:       "0x8B9EfAA487bAf75a37588fa9A1603c10aF5508c2",
		DelegateNonce: 3,
		Authorization: &evm.Authorization{
			Delegate:     "0x0000000000000000000000000000000000dEaD",
			AccountNonce: 1,
		},
	}}
}

func TestEncodeIntentRoundTrips(t *testing.T) {
	t.Parallel()

	cases := map[string]evm.TxIntent{
		"transfer, self payment": {
			ChainID: 11155111, Action: evm.ActionTransfer, Payment: selfPaymentFixture(),
			To: "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", Value: "5000000000000000",
		},
		"transfer, sponsored payment": {
			ChainID: 11155111, Action: evm.ActionTransfer, Payment: sponsoredPaymentFixture(),
			To: "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", Value: "5000000000000000",
		},
		"erc20_transfer, self payment": {
			ChainID: 11155111, Action: evm.ActionERC20Transfer, Payment: selfPaymentFixture(),
			Token: demoTokenAddress, To: "0x8B9EfAA487bAf75a37588fa9A1603c10aF5508c2", Amount: "10000000",
		},
		"erc20_transfer, sponsored payment": {
			ChainID: 11155111, Action: evm.ActionERC20Transfer, Payment: sponsoredPaymentFixture(),
			Token: demoTokenAddress, To: "0x8B9EfAA487bAf75a37588fa9A1603c10aF5508c2", Amount: "10000000",
		},
		"erc20_approve, self payment": {
			ChainID: 11155111, Action: evm.ActionERC20Approve, Payment: selfPaymentFixture(),
			Token: demoTokenAddress, Spender: "0x8B9EfAA487bAf75a37588fa9A1603c10aF5508c2", Amount: "5000000",
		},
		"erc20_approve, sponsored payment": {
			ChainID: 11155111, Action: evm.ActionERC20Approve, Payment: sponsoredPaymentFixture(),
			Token: demoTokenAddress, Spender: "0x8B9EfAA487bAf75a37588fa9A1603c10aF5508c2", Amount: "5000000",
		},
		"delegation, no payment block": {
			ChainID: 11155111, Action: evm.ActionDelegation, Payment: evm.Payment{Self: nil, Sponsored: nil},
			AccountNonce: 2,
		},
		"sponsor_envelope, self payment": {
			ChainID: 11155111, Action: evm.ActionSponsorEnvelope, Payment: selfPaymentFixture(),
			To: "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", Ingredient: []byte{0x01, 0x02, 0x03},
		},
		"sponsor_delegation, self payment": {
			ChainID: 11155111, Action: evm.ActionSponsorDelegation, Payment: selfPaymentFixture(),
			To: "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", Ingredient: []byte{0x04, 0x05},
		},
	}

	for name, tx := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			payload, err := evm.EncodeIntent(tx)
			require.NoError(t, err,
				"encoding %+v", tx)

			out, err := evm.DecodeIntent(payload)
			require.NoError(t, err,
				"decoding the payload EncodeIntent built for %+v", tx)

			require.Equal(t, tx, out)
		})
	}
}

// Reject a zero-valued numeric field where an action name is required.
func TestDecodeIntentRejectsNumericZeroAction(t *testing.T) {
	t.Parallel()

	// Construct malformed fields directly, bypassing the validated encoder.
	payload := canonical.New().
		Uint64(1).
		Uint64(11155111).
		Uint64(0). // not an action name
		String("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf").
		String("5000000000000000").
		Uint64(21000).
		String("30000000000").
		String("1500000000").
		Bytes(nil).
		Finish()

	_, err := evm.DecodeIntent(payload)
	require.Error(t, err,
		"DecodeIntent accepted a payload of the former (pre-wave-1) wire shape")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

func TestDecodeIntentRefusesUnknownAction(t *testing.T) {
	t.Parallel()

	payload := canonical.New().
		Uint64(1).
		Uint64(11155111).
		String("self_destruct").
		String("self").
		Uint64(0).
		Uint64(21000).
		String("30000000000").
		String("1000000000").
		String("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf").
		String("0").
		Finish()

	_, err := evm.DecodeIntent(payload)
	require.Error(t, err,
		"DecodeIntent accepted an action string outside this package's Action enum")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// A delegation payload has no payment block. Its account nonce is an eight-byte
// integer, so a length-prefixed payment mode must be rejected at that position.
func TestDecodeIntentRefusesADelegationPayloadCarryingAPaymentBlock(t *testing.T) {
	t.Parallel()

	payload := canonical.New().
		Uint64(1).
		Uint64(11155111).
		String("delegation").
		String("self").
		Uint64(0).
		Uint64(21000).
		String("30000000000").
		String("1000000000").
		Uint64(2). // account_nonce, never reached: the payment block above already breaks decoding
		Finish()

	_, err := evm.DecodeIntent(payload)
	require.Error(t, err,
		"DecodeIntent accepted a delegation payload carrying a payment block")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestDecodeIntentRefusesADelegationPayloadWithTrailingBytes is this file's
// own distinct equivalence class from the payment-block case above: a
// delegation payload whose account_nonce decodes cleanly but is followed
// by one more field than "delegation" ever carries. Finish's own
// declared-vs-read field count is what refuses it, not a length mismatch.
func TestDecodeIntentRefusesADelegationPayloadWithTrailingBytes(t *testing.T) {
	t.Parallel()

	payload := canonical.New().
		Uint64(1).
		Uint64(11155111).
		String("delegation").
		Uint64(2). // account_nonce, the one field this action's decoder reads
		String("unexpected trailing field").
		Finish()

	_, err := evm.DecodeIntent(payload)
	require.Error(t, err,
		"DecodeIntent accepted a delegation payload with a trailing field")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// Reject an empty ingredient at the envelope boundary, before ingredient decoding.
func TestDecodeIntentRefusesAnEmptyEnvelopeIngredient(t *testing.T) {
	t.Parallel()

	for _, action := range []evm.Action{evm.ActionSponsorEnvelope, evm.ActionSponsorDelegation} {
		t.Run(string(action), func(t *testing.T) {
			t.Parallel()

			payload := canonical.New().
				Uint64(1).
				Uint64(11155111).
				String(string(action)).
				String("self").
				Uint64(0).
				Uint64(134816).
				String("2303209824").
				String("50000000").
				String("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf").
				Bytes(nil). // the ingredient: zero bytes
				Finish()

			_, err := evm.DecodeIntent(payload)
			require.Error(t, err,
				"DecodeIntent accepted an envelope payload with an empty ingredient")
			require.ErrorIs(t, err, chain.ErrIntentInvalid)
		})
	}
}

// TestDecodeIntentRejectsUnknownVersion catches a version check that has
// been weakened or removed. The payload is otherwise a complete, validly
// shaped TxIntent -- every field EncodeIntent would write, with the same
// values demoIntent uses -- so that if the version check disappeared,
// decoding would otherwise succeed cleanly.
func TestDecodeIntentRejectsUnknownVersion(t *testing.T) {
	t.Parallel()

	intent := demoIntent()
	payload := canonical.New().
		Uint64(notATxIntentVersion).
		Uint64(intent.ChainID).
		String(string(intent.Action)).
		String("self").
		Uint64(intent.Payment.Self.Nonce).
		Uint64(intent.Payment.Self.GasLimit).
		String(intent.Payment.Self.MaxFeePerGas).
		String(intent.Payment.Self.MaxPriorityFeePerGas).
		String(intent.To).
		String(intent.Value).
		Finish()

	_, err := evm.DecodeIntent(payload)
	require.Error(t, err,
		"want error for an unknown TxIntent version, got nil")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}
