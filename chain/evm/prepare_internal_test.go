package evm

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
)

// checkEnvelopeAuthorizationInvalidValue is the same refused value
// contract_range_test.go's own invalidCanonicalValue names at the package's
// black-box doors: math.MaxInt64+1 (2^63), one above the canonical int64
// range. Defined again here, rather than imported, because this file
// is package evm (a white-box test), and contract_range_test.go's own
// constant lives in evm_test. check 5's own accepted side is not
// duplicated here: it is proven at the black-box doors (NewIntent,
// DecodeIntent, DecodeIngredient), and every envelope this file's own
// happy-path fixtures build already exercises check 5 with an accepted
// tuple.
const checkEnvelopeAuthorizationInvalidValue uint64 = math.MaxInt64 + 1

// Exercise the envelope nonce bound directly: decoding would reject this value
// first and could hide a missing check on an independently constructed tuple.
//
// The assertion names the message, not only the sentinel: with the rule
// removed, this tuple still fails -- one step later, recovering an authority
// from an all-zero signature -- and a test asserting only chain.ErrIntentInvalid
// would stay green through the deletion.
func TestCheckEnvelopeAuthorizationRefusesANonceAboveTheContractsInt64Range(t *testing.T) {
	t.Parallel()

	tuple := AuthorizationTuple{
		ChainID:  11155111,
		Delegate: zeroAddress,
		Nonce:    checkEnvelopeAuthorizationInvalidValue,
		YParity:  0,
		R:        [32]byte{},
		S:        [32]byte{},
	}

	err := checkEnvelopeAuthorization(ActionSponsorDelegation, 11155111,
		"0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", tuple)
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
	require.ErrorContains(t, err, "exceeds the canonical int64 range")
}

// TestCheckEnvelopeAuthorizationRefusesAChainIDAboveTheContractsInt64Range
// is the nonce test's own twin for the tuple's chain id -- the field
// checkAuthorizationTuple never looked at, so check 5 needed its own new
// call to reach it (prepare.go). chainID and tuple.ChainID are the same
// out-of-range value here on purpose: the existing "tuple.ChainID !=
// chainID" comparison would pass on this pair (they are equal), so a
// refusal here can only be the new bound, not the older mismatch check --
// the same isolation TestCheckEnvelopeAuthorizationRefusesANonceAboveTheContractsInt64Range's
// own doc comment argues for the nonce.
func TestCheckEnvelopeAuthorizationRefusesAChainIDAboveTheContractsInt64Range(t *testing.T) {
	t.Parallel()

	tuple := AuthorizationTuple{
		ChainID:  checkEnvelopeAuthorizationInvalidValue,
		Delegate: zeroAddress,
		Nonce:    1,
		YParity:  0,
		R:        [32]byte{},
		S:        [32]byte{},
	}

	err := checkEnvelopeAuthorization(ActionSponsorDelegation, checkEnvelopeAuthorizationInvalidValue,
		"0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", tuple)
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
	require.ErrorContains(t, err, "exceeds the canonical int64 range")
}

// Exercise the missing-tuple guard directly because DecodeIngredient rejects
// this malformed shape before it can reach envelope validation.
func TestCheckEnvelopeIngredientPresenceRefusesADelegationWithoutATuple(t *testing.T) {
	t.Parallel()

	err := checkEnvelopeIngredientPresence(ActionSponsorDelegation, Ingredient{Action: nil, Authorization: nil})
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
	require.ErrorContains(t, err, "must carry an authorization tuple")
}
