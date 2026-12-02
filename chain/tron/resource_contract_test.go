package tron_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/fbsobreira/gotron-sdk/pkg/proto/core"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/vilna-io/vks-core/chain/tron"
)

type actionOracle struct {
	params      chain.Params
	message     proto.Message
	enum        core.Transaction_Contract_ContractType
	url, action string
	fee         int64
}

// Literal addresses, enum values, type URLs and ABI below are independent of
// production helpers. Messages use the pinned official protocol protobuf SDK.
func actionOracles(t *testing.T) []actionOracle {
	t.Helper()
	owner := mustDecodeHex(t, "417e5f4552091a69125d5dfcb7b8c2659029395bdf")
	to := mustDecodeHex(t, "41f5bc85c8b0f6554dda01a7c39ada4bb13887971f")
	ref := tron.Reference{
		RefBlockBytes:    []byte{0x12, 0x34},
		RefBlockHash:     []byte{1, 2, 3, 4, 5, 6, 7, 8},
		TimestampUnixMs:  1700000000000,
		ExpirationUnixMs: 1700000060000,
	}
	const recipient = "TYNYPqVYqj7Fv8CqV3AJZ4mmhNuAx7CxHe"
	const maxUint256 = "115792089237316195423570985008687907853269984665640564039457584007913129639935"
	abi := mustDecodeHex(
		t,
		"a9059cbb000000000000000000000000f5bc85c8b0f6554dda01a7c39ada4bb13887971fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	)

	return []actionOracle{
		{
			tron.TRC20TransferParams{
				Reference: ref,
				Token:     "TDt1LWeDbs6ymSN5Bo4mW72wrnwAU64Cme",
				To:        recipient,
				Amount:    maxUint256,
				FeeLimit:  9223372036854775807,
			},
			&core.TriggerSmartContract{
				OwnerAddress:    owner,
				ContractAddress: mustDecodeHex(t, "412ae4afab0e243534eb38a941f5385145ea3a6964"),
				Data:            abi,
			},
			31,
			"TriggerSmartContract",
			`{"kind":"trc20_transfer","token":"` + "TDt1LWeDbs6ymSN5Bo4mW72wrnwAU64Cme" + `","to":"` + recipient + `","amount":"` + maxUint256 + `","fee_limit":"9223372036854775807"}`,
			9223372036854775807,
		},
		{
			tron.AccountCreateParams{Reference: ref, To: recipient},
			&core.AccountCreateContract{OwnerAddress: owner, AccountAddress: to},
			0,
			"AccountCreateContract",
			`{"kind":"account_create","to":"` + recipient + `"}`,
			0,
		},
		{
			tron.StakeParams{Reference: ref, Resource: tron.ResourceBandwidth, Amount: 1},
			&core.FreezeBalanceV2Contract{OwnerAddress: owner, FrozenBalance: 1, Resource: 0},
			54,
			"FreezeBalanceV2Contract",
			`{"kind":"stake","resource":"bandwidth","amount":"1"}`,
			0,
		},
		{
			tron.StakeParams{Reference: ref, Resource: tron.ResourceEnergy, Amount: 9223372036854775807},
			&core.FreezeBalanceV2Contract{OwnerAddress: owner, FrozenBalance: 9223372036854775807, Resource: 1},
			54,
			"FreezeBalanceV2Contract",
			`{"kind":"stake","resource":"energy","amount":"9223372036854775807"}`,
			0,
		},
		{
			tron.DelegateResourceParams{Reference: ref, To: recipient, Resource: tron.ResourceEnergy, Amount: 123},
			&core.DelegateResourceContract{OwnerAddress: owner, ReceiverAddress: to, Resource: 1, Balance: 123},
			57,
			"DelegateResourceContract",
			`{"kind":"delegate_resource","to":"` + recipient + `","resource":"energy","amount":"123"}`,
			0,
		},
		{
			tron.UndelegateResourceParams{Reference: ref, To: recipient, Resource: tron.ResourceBandwidth, Amount: 123},
			&core.UnDelegateResourceContract{OwnerAddress: owner, ReceiverAddress: to, Resource: 0, Balance: 123},
			58,
			"UnDelegateResourceContract",
			`{"kind":"undelegate_resource","to":"` + recipient + `","resource":"bandwidth","amount":"123"}`,
			0,
		},
		{
			tron.UnstakeParams{Reference: ref, Resource: tron.ResourceEnergy, Amount: 123},
			&core.UnfreezeBalanceV2Contract{OwnerAddress: owner, UnfreezeBalance: 123, Resource: 1},
			55,
			"UnfreezeBalanceV2Contract",
			`{"kind":"unstake","resource":"energy","amount":"123"}`,
			0,
		},
		{
			tron.WithdrawUnstakedParams{Reference: ref},
			&core.WithdrawExpireUnfreezeContract{OwnerAddress: owner},
			56,
			"WithdrawExpireUnfreezeContract",
			`{"kind":"withdraw_unstaked"}`,
			0,
		},
	}
}

func oracleRaw(t *testing.T, tc actionOracle) (*core.TransactionRaw, []byte, [32]byte) {
	t.Helper()
	value, err := proto.Marshal(tc.message)
	require.NoError(t, err)
	raw := &core.TransactionRaw{
		RefBlockBytes: []byte{0x12, 0x34},
		RefBlockHash:  []byte{1, 2, 3, 4, 5, 6, 7, 8},
		Timestamp:     1700000000000,
		Expiration:    1700000060000,
		FeeLimit:      tc.fee,
		Contract: []*core.Transaction_Contract{
			{Type: tc.enum, Parameter: &anypb.Any{TypeUrl: "type.googleapis.com/protocol." + tc.url, Value: value}},
		},
	}
	encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(raw)
	require.NoError(t, err)

	return raw, encoded, sha256.Sum256(encoded)
}

func TestActionContractVectors(t *testing.T) {
	t.Parallel()
	for _, tc := range actionOracles(t) {
		t.Run(tc.url, func(t *testing.T) {
			t.Parallel()
			expected, encoded, digest := oracleRaw(t, tc)
			intent, err := tron.NewIntent(demoChainGID, tc.params)
			require.NoError(t, err)
			plan, err := tron.Prepare(demoAccount(t), intent)
			require.NoError(t, err)
			require.Len(t, plan.Requests, 1)
			require.Equal(t, digest[:], plan.Requests[0].Message)
			sig := dcrecdsa.Sign(privateKeyForScalar(t, 1), plan.Requests[0].Message).Serialize()
			assembled, err := (tron.Family{}).Assemble(intent, plan, []chain.Signature{{Index: 0, Value: sig}})
			require.NoError(t, err)
			var tx core.Transaction
			require.NoError(t, proto.Unmarshal(assembled.Raw, &tx))
			require.Len(t, tx.GetSignature(), 1)
			require.True(t, proto.Equal(expected, tx.GetRawData()))
			actual, err := (proto.MarshalOptions{Deterministic: true}).Marshal(tx.GetRawData())
			require.NoError(t, err)
			require.Equal(t, encoded, actual)
			require.Equal(t, hex.EncodeToString(digest[:]), assembled.TxID)
			view, err := tron.View(demoAccount(t), intent)
			require.NoError(t, err)
			require.Equal(t, digest[:], view.Digests[0])
			require.JSONEq(
				t,
				`{"family":"tron","network":"Nile (tron:3448148188)",`+
					`"ref_block_bytes":"1234","ref_block_hash":"0102030405060708",`+
					`"timestamp_unix_ms":1700000000000,"expiration_unix_ms":1700000060000,"action":`+tc.action+`}`,
				string(view.Body),
			)
		})
	}
}
