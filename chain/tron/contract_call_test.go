package tron_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"testing"

	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/fbsobreira/gotron-sdk/pkg/proto/core"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"google.golang.org/protobuf/proto"

	"github.com/vilna-io/vks-core/chain/tron"
)

func TestContractCallPreservesRawData(t *testing.T) {
	t.Parallel()
	for _, data := range [][]byte{{}, {0, 255, 1}, bytes.Repeat([]byte{0xab}, 16000)} {
		want := bytes.Clone(data)
		reference := demoIntent()
		p := tron.ContractCallParams{
			RefBlockBytes:    reference.RefBlockBytes,
			RefBlockHash:     reference.RefBlockHash,
			TimestampUnixMs:  reference.TimestampUnixMs,
			ExpirationUnixMs: reference.ExpirationUnixMs,
			To:               reference.To,
			Value:            int64(len(data)),
			Data:             data,
			FeeLimit:         1000000,
		}
		i, err := tron.NewIntent("tron:3448148188", p)
		require.NoError(t, err)
		if len(data) > 0 {
			data[0] ^= 255
		}
		decoded, err := tron.DecodeParams(i)
		require.NoError(t, err)
		decodedCall, ok := decoded.(tron.ContractCallParams)
		require.True(t, ok)
		require.True(t, bytes.Equal(want, decodedCall.Data))
		if len(decodedCall.Data) > 0 {
			decodedCall.Data[0] ^= 255
		}
		plan, err := tron.Prepare(demoAccount(t), i)
		require.NoError(t, err)
		sig := dcrecdsa.Sign(privateKeyForScalar(t, 1), plan.Requests[0].Message).Serialize()
		out, err := (tron.Family{}).Assemble(i, plan, []chain.Signature{{Index: 0, Value: sig}})
		require.NoError(t, err)
		var tx core.Transaction
		require.NoError(t, proto.Unmarshal(out.Raw, &tx))
		raw := tx.GetRawData()
		require.Equal(t, reference.RefBlockBytes, raw.GetRefBlockBytes())
		require.Equal(t, reference.RefBlockHash, raw.GetRefBlockHash())
		require.Equal(t, reference.TimestampUnixMs, raw.GetTimestamp())
		require.Equal(t, reference.ExpirationUnixMs, raw.GetExpiration())
		require.Equal(t, p.FeeLimit, raw.GetFeeLimit())
		require.Len(t, raw.GetContract(), 1)
		c := raw.GetContract()[0]
		require.Equal(t, core.Transaction_Contract_TriggerSmartContract, c.GetType())
		require.Zero(t, c.GetPermissionId())
		var call core.TriggerSmartContract
		require.NoError(t, c.GetParameter().UnmarshalTo(&call))
		require.True(t, bytes.Equal(want, call.GetData()))
		require.Equal(t, p.Value, call.GetCallValue())
		to, err := tron.AddressBytes(p.To)
		require.NoError(t, err)
		require.Equal(t, to, call.GetContractAddress())
		owner, err := tron.DeriveAddress(demoAccount(t))
		require.NoError(t, err)
		ownerBytes, err := tron.AddressBytes(owner)
		require.NoError(t, err)
		require.Equal(t, ownerBytes, call.GetOwnerAddress())
		encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(raw)
		require.NoError(t, err)
		digest := sha256.Sum256(encoded)
		require.Equal(t, digest[:], plan.Requests[0].Message)
		view, err := tron.View(demoAccount(t), i)
		require.NoError(t, err)
		var body viewBody
		require.NoError(t, json.Unmarshal(view.Body, &body))
		require.Equal(t, reference.TimestampUnixMs, body.TimestampUnixMs)
	}
}

func TestContractCallRejectsInvalidTechnicalFields(t *testing.T) {
	t.Parallel()
	reference := demoIntent()
	valid := tron.ContractCallParams{
		RefBlockBytes:    reference.RefBlockBytes,
		RefBlockHash:     reference.RefBlockHash,
		TimestampUnixMs:  reference.TimestampUnixMs,
		ExpirationUnixMs: reference.ExpirationUnixMs,
		To:               reference.To,
		Value:            0,
		FeeLimit:         1,
	}
	for _, mutate := range []func(*tron.ContractCallParams){
		func(p *tron.ContractCallParams) { p.Value = -1 },
		func(p *tron.ContractCallParams) { p.FeeLimit = 0 },
		func(p *tron.ContractCallParams) { p.To = "" },
		func(p *tron.ContractCallParams) { p.RefBlockBytes = []byte{1} },
		func(p *tron.ContractCallParams) { p.ExpirationUnixMs = p.TimestampUnixMs },
		func(p *tron.ContractCallParams) { p.Data = make([]byte, chain.MaxIntentPayloadBytes) },
	} {
		p := valid
		mutate(&p)
		_, err := tron.NewIntent(demoChainGID, p)
		require.ErrorIs(t, err, chain.ErrIntentInvalid)
	}
	_, err := tron.DecodeIntent(make([]byte, chain.MaxIntentPayloadBytes+1))
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}
