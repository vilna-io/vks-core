package evm_test

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-core/chain/evm"
)

// Exercise both sides of the family's int64 policy boundary. The codec itself
// supports larger uint64 values, so it cannot enforce this domain restriction.
const (
	invalidCanonicalValue uint64 = math.MaxInt64 + 1 // 2^63, refused
	validCanonicalValue   uint64 = math.MaxInt64     // 2^63-1, accepted
)

// delegationIntentWithNonce and sponsoredIntentWithNonce are the two
// payload shapes that carry an authorization nonce without carrying a whole
// tuple: a revocation's own account nonce, and a sponsored payment's
// installation hint.
func delegationIntentWithNonce(nonce uint64) evm.TxIntent {
	return evm.TxIntent{ChainID: appendixAChainID, Action: evm.ActionDelegation, AccountNonce: nonce}
}

func sponsoredIntentWithNonce(nonce uint64) evm.TxIntent {
	t := sponsoredTransferIntent()
	t.Payment.Sponsored.Authorization.AccountNonce = nonce

	return t
}

// transferParamsWithHintNonce is a well-formed sponsored transfer whose
// installation hint names nonce -- the only field this mutates away from
// sponsoredTransferIntent.
func transferParamsWithHintNonce(nonce uint64) evm.TransferParams {
	t := sponsoredIntentWithNonce(nonce)

	return evm.TransferParams{To: t.To, Value: t.Value, Payment: t.Payment}
}

// selfTransferParamsWithNonce and selfTransferParamsWithGasLimit are
// transferParamsFromDemo with exactly one self-payment field mutated.
func selfTransferParamsWithNonce(nonce uint64) evm.TransferParams {
	p := transferParamsFromDemo()
	p.Payment.Self.Nonce = nonce

	return p
}

func selfTransferParamsWithGasLimit(gasLimit uint64) evm.TransferParams {
	p := transferParamsFromDemo()
	p.Payment.Self.GasLimit = gasLimit

	return p
}

// sponsorEnvelopeParamsWithSelfNonce is a well-formed SponsorEnvelopeParams
// whose own gas payment names nonce -- checkParamsShape's envelope branch
// runs checkSelfPayment too, and this is the fixture that proves it: the
// ingredient bytes are never decoded by NewIntent (only their length is
// looked at), so any non-empty slice stands in for one.
func sponsorEnvelopeParamsWithSelfNonce(nonce uint64) evm.SponsorEnvelopeParams {
	return evm.SponsorEnvelopeParams{
		To:         demoIntent().To,
		Ingredient: []byte{0x01},
		Payment: evm.SelfPayment{
			Nonce: nonce, GasLimit: 21000,
			MaxFeePerGas: "30000000000", MaxPriorityFeePerGas: "1500000000",
		},
	}
}

// sponsoredIntentWithDelegateNonce and selfIntentWithNonce/GasLimit are
// TestDecodeIntentRefusesValuesAboveTheCanonicalInt64Range's own wire-level
// mirrors of the params-level fixtures above.
func sponsoredIntentWithDelegateNonce(delegateNonce uint64) evm.TxIntent {
	t := sponsoredTransferIntent()
	t.Payment.Sponsored.DelegateNonce = delegateNonce

	return t
}

func selfIntentWithNonce(nonce uint64) evm.TxIntent {
	t := demoIntent()
	t.Payment.Self.Nonce = nonce

	return t
}

func selfIntentWithGasLimit(gasLimit uint64) evm.TxIntent {
	t := demoIntent()
	t.Payment.Self.GasLimit = gasLimit

	return t
}

func intentWithChainID(chainID uint64) evm.TxIntent {
	t := demoIntent()
	t.ChainID = chainID

	return t
}

// TestNewIntentRefusesValuesAboveTheCanonicalInt64Range closes the first of
// the four ingresses the board's own fix names: a params value NewIntent
// would otherwise encode into a payload its own DecodeIntent refuses, or
// that the canonical int64 range cannot hold regardless. Every numeric field
// this family's view renders is covered, each at both sides of the bound.
// L10: deleting checkCanonicalValue's call at any one of its call sites
// (params.go) turns the matching case red and no other.
func TestNewIntentRefusesValuesAboveTheCanonicalInt64Range(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		chainGID string
		params   chain.Params
		refused  bool
		sentinel error
	}{
		"chain_id at the bound": {
			chainGID: "eip155:9223372036854775808", params: transferParamsFromDemo(),
			refused: true, sentinel: chain.ErrChainGIDUnsupported,
		},
		"chain_id one below the bound": {
			chainGID: "eip155:9223372036854775807", params: transferParamsFromDemo(), refused: false,
		},
		"a self payment's nonce at the bound": {
			chainGID: demoChainGID, params: selfTransferParamsWithNonce(invalidCanonicalValue),
			refused: true, sentinel: chain.ErrIntentInvalid,
		},
		"a self payment's nonce one below the bound": {
			chainGID: demoChainGID, params: selfTransferParamsWithNonce(validCanonicalValue), refused: false,
		},
		"a self payment's gas limit at the bound": {
			chainGID: demoChainGID, params: selfTransferParamsWithGasLimit(invalidCanonicalValue),
			refused: true, sentinel: chain.ErrIntentInvalid,
		},
		"a self payment's gas limit one below the bound": {
			chainGID: demoChainGID, params: selfTransferParamsWithGasLimit(validCanonicalValue), refused: false,
		},
		"an envelope's own self payment nonce at the bound": {
			chainGID: demoChainGID, params: sponsorEnvelopeParamsWithSelfNonce(invalidCanonicalValue),
			refused: true, sentinel: chain.ErrIntentInvalid,
		},
		"an envelope's own self payment nonce one below the bound": {
			chainGID: demoChainGID, params: sponsorEnvelopeParamsWithSelfNonce(validCanonicalValue), refused: false,
		},
		"a sponsored payment's delegate nonce at the bound": {
			chainGID: demoChainGID, params: sponsoredTransferParams(invalidCanonicalValue),
			refused: true, sentinel: chain.ErrIntentInvalid,
		},
		"a sponsored payment's delegate nonce one below the bound": {
			chainGID: demoChainGID, params: sponsoredTransferParams(validCanonicalValue), refused: false,
		},
		"an installation hint's account nonce at the bound": {
			chainGID: demoChainGID, params: transferParamsWithHintNonce(invalidCanonicalValue),
			refused: true, sentinel: chain.ErrIntentInvalid,
		},
		"an installation hint's account nonce one below the bound": {
			chainGID: demoChainGID, params: transferParamsWithHintNonce(validCanonicalValue), refused: false,
		},
		"a revocation's account nonce at the bound": {
			chainGID: demoChainGID, params: evm.DelegationParams{AccountNonce: invalidCanonicalValue},
			refused: true, sentinel: chain.ErrIntentInvalid,
		},
		"a revocation's account nonce one below the bound": {
			chainGID: demoChainGID, params: evm.DelegationParams{AccountNonce: validCanonicalValue}, refused: false,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := evm.NewIntent(tc.chainGID, tc.params)

			if !tc.refused {
				require.NoError(t, err, "NewIntent refused a value inside the canonical int64 range")

				return
			}

			require.Error(t, err, "NewIntent minted an intent above the canonical int64 range")
			require.ErrorIs(t, err, tc.sentinel)
		})
	}
}

// sponsoredTransferParams is sponsoredTransferIntent's own TransferParams
// form with delegateNonce as its payment's delegate_nonce -- the fixture
// the delegate-nonce rows above mutate.
func sponsoredTransferParams(delegateNonce uint64) evm.TransferParams {
	t := sponsoredTransferIntent()
	t.Payment.Sponsored.DelegateNonce = delegateNonce

	return evm.TransferParams{To: t.To, Value: t.Value, Payment: t.Payment}
}

// TestDecodeIntentRefusesValuesAboveTheCanonicalInt64Range closes the
// second ingress: a payload reaching this package from a hub, which
// NewIntent never saw. EncodeIntent performs no business validation of its
// own (the same division of labour every other field holds), so the
// encoder is what builds the hostile payload here.
func TestDecodeIntentRefusesValuesAboveTheCanonicalInt64Range(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		intent  evm.TxIntent
		refused bool
	}{
		"chain_id at the bound":                      {intentWithChainID(invalidCanonicalValue), true},
		"chain_id one below the bound":               {intentWithChainID(validCanonicalValue), false},
		"a self payment's nonce at the bound":        {selfIntentWithNonce(invalidCanonicalValue), true},
		"a self payment's nonce one below the bound": {selfIntentWithNonce(validCanonicalValue), false},
		"a self payment's gas limit at the bound":    {selfIntentWithGasLimit(invalidCanonicalValue), true},
		"a self payment's gas limit one below the bound": {
			selfIntentWithGasLimit(validCanonicalValue), false,
		},
		"a sponsored payment's delegate nonce at the bound": {
			sponsoredIntentWithDelegateNonce(invalidCanonicalValue), true,
		},
		"a sponsored payment's delegate nonce one below the bound": {
			sponsoredIntentWithDelegateNonce(validCanonicalValue), false,
		},
		"an installation hint's account nonce at the bound": {
			sponsoredIntentWithNonce(invalidCanonicalValue), true,
		},
		"an installation hint's account nonce one below the bound": {
			sponsoredIntentWithNonce(validCanonicalValue), false,
		},
		"a revocation's account nonce at the bound": {
			delegationIntentWithNonce(invalidCanonicalValue), true,
		},
		"a revocation's account nonce one below the bound": {
			delegationIntentWithNonce(validCanonicalValue), false,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			payload, err := evm.EncodeIntent(tc.intent)
			require.NoError(t, err)

			_, err = evm.DecodeIntent(payload)

			if !tc.refused {
				require.NoError(t, err, "DecodeIntent refused a value inside the canonical int64 range")

				return
			}

			require.Error(t, err, "DecodeIntent accepted a value above the canonical int64 range")
			require.ErrorIs(t, err, chain.ErrIntentInvalid)
		})
	}
}

// TestDecodeIngredientRefusesValuesAboveTheCanonicalInt64Range closes the
// third ingress: the ingredient a sponsor's envelope consumes, carrying
// either an action signature's own delegate nonce or a whole authorization
// tuple.
func TestDecodeIngredientRefusesValuesAboveTheCanonicalInt64Range(t *testing.T) {
	t.Parallel()

	actionWithDelegateNonce := func(nonce uint64) evm.Ingredient {
		a := ingredientActionFixture()
		a.DelegateNonce = nonce

		return evm.Ingredient{Action: &a}
	}

	authWithChainID := func(chainID uint64) evm.Ingredient {
		a := ingredientAuthorizationFixture()
		a.ChainID = chainID

		return evm.Ingredient{Authorization: &a}
	}

	authWithNonce := func(nonce uint64) evm.Ingredient {
		a := ingredientAuthorizationFixture()
		a.Nonce = nonce

		return evm.Ingredient{Authorization: &a}
	}

	cases := map[string]struct {
		ingredient evm.Ingredient
		refused    bool
	}{
		"an action signature's delegate nonce at the bound": {
			actionWithDelegateNonce(invalidCanonicalValue), true,
		},
		"an action signature's delegate nonce one below the bound": {
			actionWithDelegateNonce(validCanonicalValue), false,
		},
		"an authorization tuple's chain id at the bound": {
			authWithChainID(invalidCanonicalValue), true,
		},
		"an authorization tuple's chain id one below the bound": {
			authWithChainID(validCanonicalValue), false,
		},
		"an authorization tuple's nonce at the bound": {
			authWithNonce(invalidCanonicalValue), true,
		},
		"an authorization tuple's nonce one below the bound": {
			authWithNonce(validCanonicalValue), false,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := evm.DecodeIngredient(evm.EncodeIngredient(tc.ingredient))

			if !tc.refused {
				require.NoError(t, err, "DecodeIngredient refused a value inside the canonical int64 range")

				return
			}

			require.Error(t, err, "DecodeIngredient accepted a value above the canonical int64 range")
			require.ErrorIs(t, err, chain.ErrIntentInvalid)
		})
	}
}

// TestSponsorDelegationRefusesATupleAboveTheCanonicalInt64Range closes the
// fourth ingress end to end: a correctly signed revocation ingredient whose
// tuple nonce names the bound, handed to Prepare as a sponsor_delegation
// envelope. Without the bound the envelope would be signed and broadcast,
// the node would skip the tuple (the EIP-7702 case this bound subsumes), and
// the delegate would stay installed with nothing in the receipt to say so.
//
// Decoding rejects this value before envelope validation. The independent
// envelope guard is exercised directly in prepare_internal_test.go.
func TestSponsorDelegationRefusesATupleAboveTheCanonicalInt64Range(t *testing.T) {
	t.Parallel()

	sponsorAcc := demoAccount(t)

	toPriv := envelopeSponsoredPrivateKey(t)

	toAddr, err := evm.DeriveAddress(envelopeSponsoredAccount(t))
	require.NoError(t, err)

	tuple := signAuthorizationTuple(t, toPriv, appendixAChainID, zeroDelegateAddress, invalidCanonicalValue)
	intent := envelopeIntentFrom(evm.ActionSponsorDelegation, toAddr, evm.Ingredient{Authorization: &tuple})

	_, err = evm.Prepare(sponsorAcc, wireEnvelope(t, intent))
	require.Error(t, err, "Prepare accepted a revocation above the canonical int64 range")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestPrepareRefusesASponsoredInstallationAboveTheCanonicalInt64Range closes
// the sponsored path's own tuple construction end to end: a sponsored
// transfer whose installation hint carries an account nonce above the
// canonical int64 range must never reach buildSponsoredAuthorizationTuple
// (prepare.go) at all. DecodeIntent's own bound (intent.go,
// decodeSponsoredPayment) refuses it first, inside rebuildTransaction,
// before prepareSponsoredPlan ever builds a signing request from it --
// every intent Prepare sees arrives through DecodeIntent, the same reason
// this ingress cannot be told apart from that one by an end-to-end test any
// more finely than this.
func TestPrepareRefusesASponsoredInstallationAboveTheCanonicalInt64Range(t *testing.T) {
	t.Parallel()

	acc := demoAccount(t)

	payload, err := evm.EncodeIntent(sponsoredIntentWithNonce(invalidCanonicalValue))
	require.NoError(t, err)

	_, err = evm.Prepare(acc, wireIntent(payload))
	require.Error(t, err, "Prepare accepted an installation hint above the canonical int64 range")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}
