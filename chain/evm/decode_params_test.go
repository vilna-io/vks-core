package evm_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-core/chain/evm"
)

func TestDecodeParamsRoundTrip(t *testing.T) {
	t.Parallel()

	for index, p := range decodeParamsCases() {
		t.Run(fmt.Sprintf("%s/%s/case-%d", p.Kind(), p.Form(), index), func(t *testing.T) {
			t.Parallel()

			i, err := evm.NewIntent("eip155:1", p)
			require.NoError(t, err)
			decoded, err := (evm.Family{}).DecodeParams(i)
			require.NoError(t, err)
			require.Equal(t, p, decoded)
			require.Equal(t, p.Family(), decoded.Family())
			require.Equal(t, p.Kind(), decoded.Kind())
			require.Equal(t, p.Form(), decoded.Form())
			again, err := evm.NewIntent(i.ChainGID, decoded)
			require.NoError(t, err)
			require.Equal(t, i.Payload, again.Payload)
		})
	}
}

func TestDecodeParamsStructuralErrors(t *testing.T) {
	t.Parallel()

	i, err := evm.NewIntent("eip155:1", (decodeParamsCases())[0])
	require.NoError(t, err)
	for name, change := range map[string]func(*chain.Intent){
		"foreign namespace": func(i *chain.Intent) { i.ChainGID = "solana:mainnet" },
		"unknown kind":      func(i *chain.Intent) { i.Kind = "unknown" },
		"version":           func(i *chain.Intent) { i.Payload = append([]byte(nil), i.Payload...); i.Payload[9] = 99 },
		"truncated":         func(i *chain.Intent) { i.Payload = i.Payload[:len(i.Payload)-1] },
		"trailer":           func(i *chain.Intent) { i.Payload = append(append([]byte(nil), i.Payload...), 0) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			bad := i
			change(&bad)
			_, err := evm.DecodeParams(bad)
			switch name {
			case "foreign namespace":
				require.ErrorIs(t, err, chain.ErrChainGIDUnsupported)
			case "unknown kind":
				require.ErrorIs(t, err, chain.ErrKindUnsupported)
			default:
				require.ErrorIs(t, err, chain.ErrIntentInvalid)
			}
		})
	}
}

func decodeParamsCases() []chain.Params {
	self := evm.SelfPayment{Nonce: 1, GasLimit: 21000, MaxFeePerGas: "12", MaxPriorityFeePerGas: "2"}
	result := make([]chain.Params, 0, 12)
	result = append(result,
		evm.DelegationParams{AccountNonce: 9},
		evm.SponsorEnvelopeParams{To: "account", Ingredient: []byte{0, 1, 255}, Payment: self},
		evm.SponsorDelegationParams{To: "revoker", Ingredient: []byte{3, 2, 1}, Payment: self},
	)
	for _, pay := range []evm.Payment{{Self: &self}, {Sponsored: &evm.SponsoredPayment{Sponsor: "sponsor", DelegateNonce: 7}}, {Sponsored: &evm.SponsoredPayment{Sponsor: "sponsor", DelegateNonce: 8, Authorization: &evm.Authorization{Delegate: "delegate", AccountNonce: 5}}}} {
		result = append(
			result,
			evm.TransferParams{To: "recipient", Value: "9007199254740993", Payment: pay},
			evm.ERC20TransferParams{
				Token:   "token",
				To:      "recipient",
				Amount:  "115792089237316195423570985008687907853269984665640564039457584007913129639935",
				Payment: pay,
			},
			evm.ERC20ApproveParams{Token: "token", Spender: "spender", Amount: "123", Payment: pay},
		)
	}

	return result
}

func TestDecodeParamsEmbeddedDisagreement(t *testing.T) {
	t.Parallel()

	i, err := evm.NewIntent("eip155:1", decodeParamsCases()[3])
	require.NoError(t, err)
	i.ChainGID = "eip155:2"
	_, err = evm.DecodeParams(i)
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
	i.ChainGID = "eip155:1"
	i.Kind = evm.ActionERC20Transfer.Kind()
	_, err = evm.DecodeParams(i)
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

func TestDecodeParamsOwnsMemory(t *testing.T) {
	t.Parallel()

	for _, p := range decodeParamsCases() {
		i, err := evm.NewIntent("eip155:1", p)
		require.NoError(t, err)
		decoded, err := evm.DecodeParams(i)
		require.NoError(t, err)
		switch got := decoded.(type) {
		case evm.SponsorEnvelopeParams:
			got.Ingredient[0] = 99
		case evm.SponsorDelegationParams:
			got.Ingredient[0] = 99
		case evm.TransferParams:
			if got.Payment.Self != nil {
				got.Payment.Self.Nonce = 99
			}
			if got.Payment.Sponsored != nil {
				got.Payment.Sponsored.Sponsor = "changed"
				if got.Payment.Sponsored.Authorization != nil {
					got.Payment.Sponsored.Authorization.Delegate = "changed"
				}
			}
		default:
			// Other cases contain no mutable ingredient bytes.
		}
		again, err := evm.DecodeParams(i)
		require.NoError(t, err)
		require.Equal(t, p, again)
	}
}

func TestDecodeParamsRejectsSponsoredEnvelopePayment(t *testing.T) {
	t.Parallel()

	payload, err := evm.EncodeIntent(
		evm.TxIntent{
			ChainID:    1,
			Action:     evm.ActionSponsorEnvelope,
			To:         "account",
			Ingredient: []byte{1},
			Payment:    evm.Payment{Sponsored: &evm.SponsoredPayment{Sponsor: "sponsor"}},
		},
	)
	require.NoError(t, err)
	_, err = evm.DecodeParams(
		chain.Intent{ChainGID: "eip155:1", Kind: evm.ActionSponsorEnvelope.Kind(), Payload: payload},
	)
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}
