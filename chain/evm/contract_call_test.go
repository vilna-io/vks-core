package evm_test

import (
	"bytes"
	"encoding/json"
	"math/big"
	"strconv"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-core/chain/evm"
)

type contractCallEventBody struct {
	To    string `json:"to"`
	Value string `json:"value"`
	Data  string `json:"data"`
}

type contractCallActionBody struct {
	Event contractCallEventBody `json:"event"`
}

type contractCallViewBody struct {
	Action contractCallActionBody `json:"action"`
}

func TestContractCallPreservesSignedBytes(t *testing.T) {
	t.Parallel()
	for _, data := range [][]byte{{}, {0, 0xff, 1}, bytes.Repeat([]byte{0xab}, 16000)} {
		t.Run(strconv.Itoa(len(data)), func(t *testing.T) {
			t.Parallel()
			want := bytes.Clone(data)
			p := evm.ContractCallParams{
				To:      "0x1111111111111111111111111111111111111111",
				Value:   strconv.Itoa(len(data)),
				Data:    data,
				Payment: demoIntent().Payment,
			}
			i, err := evm.NewIntent("eip155:11155111", p)
			require.NoError(t, err)
			if len(data) > 0 {
				data[0] ^= 0xff
			}
			decoded, err := evm.DecodeParams(i)
			require.NoError(t, err)
			call, ok := decoded.(evm.ContractCallParams)
			require.True(t, ok)
			require.Equal(t, want, call.Data)
			if len(call.Data) > 0 {
				call.Data[0] ^= 0xff
			}
			again, err := evm.DecodeParams(i)
			require.NoError(t, err)
			call, ok = again.(evm.ContractCallParams)
			require.True(t, ok)
			require.True(t, bytes.Equal(want, call.Data))
			plan, err := evm.Prepare(demoAccount(t), i)
			require.NoError(t, err)
			sig, err := crypto.Sign(plan.Requests[0].Message, demoPrivateKey(t))
			require.NoError(t, err)
			out, err := (evm.Family{}).Assemble(i, plan, []chain.Signature{{Index: 0, Value: derFrom(t, sig)}})
			require.NoError(t, err)
			var tx types.Transaction
			require.NoError(t, tx.UnmarshalBinary(out.Raw))
			require.Equal(t, uint8(types.DynamicFeeTxType), tx.Type())
			require.Equal(t, common.HexToAddress(p.To), *tx.To())
			require.Equal(t, p.Value, tx.Value().String())
			require.True(t, bytes.Equal(want, tx.Data()))
			require.Equal(t, types.LatestSignerForChainID(tx.ChainId()).Hash(&tx).Bytes(), plan.Requests[0].Message)
			v, err := evm.View(demoAccount(t), i)
			require.NoError(t, err)
			var body contractCallViewBody
			require.NoError(t, json.Unmarshal(v.Body, &body))
			require.Equal(t, "0x"+common.Bytes2Hex(want), body.Action.Event.Data)
		})
	}
}

func TestContractCallSponsoredIngredientAndGasOnlyEnvelope(t *testing.T) {
	t.Parallel()
	sponsor := demoAccount(t)
	account := envelopeSponsoredAccount(t)
	sponsorAddress, err := evm.DeriveAddress(sponsor)
	require.NoError(t, err)
	accountAddress, err := evm.DeriveAddress(account)
	require.NoError(t, err)
	data := bytes.Repeat([]byte{0, 0xff, 0xab}, 2000)
	p := evm.ContractCallParams{To: "0x1111111111111111111111111111111111111111", Value: "19", Data: data,
		Payment: evm.Payment{Sponsored: &evm.SponsoredPayment{Sponsor: sponsorAddress, DelegateNonce: 3}}}
	i, err := evm.NewIntent("eip155:"+strconv.FormatUint(appendixAChainID, 10), p)
	require.NoError(t, err)
	plan, err := evm.Prepare(account, i)
	require.NoError(t, err)
	require.Len(t, plan.Requests, 1)
	userOps := evm.PackUserOp(p.To, big.NewInt(19), data)
	digest := evm.HandleOpsDigest(appendixAChainID, accountAddress, userOps, 3, sponsorAddress)
	require.Equal(t, digest[:], plan.Requests[0].Message)
	sig, err := crypto.Sign(plan.Requests[0].Message, envelopeSponsoredPrivateKey(t))
	require.NoError(t, err)
	out, err := (evm.Family{}).Assemble(i, plan, []chain.Signature{{Index: 0, Value: derFrom(t, sig)}})
	require.NoError(t, err)
	require.Equal(t, chain.FormIngredient, out.Form)
	ingredient, err := evm.DecodeIngredient(out.Raw)
	require.NoError(t, err)
	require.Equal(t, userOps, ingredient.Action.UserOps)
	envelope := wireEnvelope(t, envelopeIntentFrom(evm.ActionSponsorEnvelope, accountAddress, ingredient))
	envelopePlan, err := evm.Prepare(sponsor, envelope)
	require.NoError(t, err)
	envelopeSig, err := crypto.Sign(envelopePlan.Requests[0].Message, demoPrivateKey(t))
	require.NoError(t, err)
	built, err := (evm.Family{}).Assemble(
		envelope,
		envelopePlan,
		[]chain.Signature{{Index: 0, Value: derFrom(t, envelopeSig)}},
	)
	require.NoError(t, err)
	var tx types.Transaction
	require.NoError(t, tx.UnmarshalBinary(built.Raw))
	require.Zero(t, tx.Value().Sign())
	require.Equal(t, common.HexToAddress(accountAddress), *tx.To())
	require.Equal(t, evm.HandleOpsCalldata(userOps, ingredient.Action.R, ingredient.Action.VS), tx.Data())
	p.Payment.Sponsored.Sponsor = accountAddress
	bad, err := evm.NewIntent(i.ChainGID, p)
	require.NoError(t, err)
	_, err = evm.Prepare(account, bad)
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

func TestContractCallRejectsTechnicalInvalidFieldsAndPayloadBudget(t *testing.T) {
	t.Parallel()
	for _, p := range []evm.ContractCallParams{
		{To: "", Value: "0"}, {To: "0x11", Value: "0"},
		{To: "0x1111111111111111111111111111111111111111", Value: "-1"},
		{To: "0x1111111111111111111111111111111111111111", Value: new(big.Int).Lsh(big.NewInt(1), 256).String()},
	} {
		p.Payment = demoIntent().Payment
		i, err := evm.NewIntent(demoChainGID, p)
		require.NoError(t, err)
		_, err = evm.Prepare(demoAccount(t), i)
		require.ErrorIs(t, err, chain.ErrIntentInvalid)
	}
	p := evm.ContractCallParams{
		To:      "0x1111111111111111111111111111111111111111",
		Value:   "0",
		Payment: demoIntent().Payment,
		Data:    make([]byte, chain.MaxIntentPayloadBytes),
	}
	_, err := evm.NewIntent(demoChainGID, p)
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
	_, err = evm.DecodeIntent(make([]byte, chain.MaxIntentPayloadBytes+1))
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}
