package evm_test

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-core/chain/evm"
)

func userOpsWithDeclaredLength(t *testing.T, declaredLen *big.Int) []byte {
	t.Helper()
	out := make([]byte, 0, common.AddressLength+64)
	out = append(out, common.HexToAddress(erc20RecipientAddress).Bytes()...)
	out = append(out, make([]byte, 32)...)

	return append(out, common.LeftPadBytes(declaredLen.Bytes(), 32)...)
}

// The source signs these exact bytes so a rejection reaches framing validation,
// not an unrelated signature or authorization failure.
func envelopeCarrying(t *testing.T, userOps []byte) (chain.Account, chain.Intent) {
	t.Helper()
	sponsorAcc := demoAccount(t)
	sponsorAddr, err := evm.DeriveAddress(sponsorAcc)
	require.NoError(t, err)
	toPriv := envelopeSponsoredPrivateKey(t)
	toAddr, err := evm.DeriveAddress(envelopeSponsoredAccount(t))
	require.NoError(t, err)
	action := signEnvelopeUserOps(t, toPriv, appendixAChainID, toAddr, sponsorAddr, 0, userOps)
	tuple := signAuthorizationTuple(t, toPriv, appendixAChainID, sepoliaDelegateAddress, 1)
	intent := envelopeIntentFrom(
		evm.ActionSponsorEnvelope,
		toAddr,
		evm.Ingredient{Action: &action, Authorization: &tuple},
	)

	return sponsorAcc, wireEnvelope(t, intent)
}

func TestEnvelopeRefusesMalformedPackedCalls(t *testing.T) {
	t.Parallel()
	trailing := append(evm.PackUserOp(erc20RecipientAddress, big.NewInt(0), nil), 1)
	cases := map[string][]byte{
		"short header":             {1, 2, 3},
		"undeclared trailing data": trailing,
		"declared data missing":    userOpsWithDeclaredLength(t, big.NewInt(1)),
		"length overflow":          userOpsWithDeclaredLength(t, new(big.Int).Lsh(big.NewInt(1), 64)),
	}
	for name, userOps := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			acc, intent := envelopeCarrying(t, userOps)
			_, err := evm.Prepare(acc, intent)
			require.ErrorIs(t, err, chain.ErrIntentInvalid)
			_, err = evm.View(acc, intent)
			require.ErrorIs(t, err, chain.ErrIntentInvalid)
		})
	}
}
