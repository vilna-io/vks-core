package bitcoin_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"testing"

	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/bitcoin"
)

func TestOrderedTransactionDigests(t *testing.T) {
	t.Parallel()

	acc := gAccount(t, protocol.AddressFormatP2WPKH)
	p := bitcoin.TransactionParams{
		Version:  2,
		LockTime: 42,
		Inputs: []bitcoin.Input{
			{
				TxID:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				Amount:       1000000,
				ScriptPubKey: mustDecodeHex("0014751e76e8199196d454941c45d1b3a323f1433bd6"),
				Sequence:     123,
			},
		},
		Outputs: []bitcoin.Output{
			{Amount: 1000, ScriptPubKey: []byte{0x51}},
			{Amount: 1000, ScriptPubKey: []byte{0x51}},
			{ScriptPubKey: []byte{0x6a}},
		},
	}
	gid := "bip122:000000000019d6689c085ae165831e93"
	i, err := bitcoin.NewIntent(gid, p)
	require.NoError(t, err)
	decoded, err := bitcoin.DecodeParams(i)
	require.NoError(t, err)
	require.Equal(t, p, decoded)
	plan, err := bitcoin.Prepare(acc, i)
	require.NoError(t, err)
	for _, change := range []func(*bitcoin.TransactionParams){
		func(p *bitcoin.TransactionParams) { p.Version++ },
		func(p *bitcoin.TransactionParams) { p.LockTime++ },
		func(p *bitcoin.TransactionParams) { p.Inputs[0].Sequence++ },
	} {
		q := p
		q.Inputs = append([]bitcoin.Input(nil), p.Inputs...)
		change(&q)
		other, e := bitcoin.NewIntent(gid, q)
		require.NoError(t, e)
		next, e := bitcoin.Prepare(acc, other)
		require.NoError(t, e)
		require.False(t, bytes.Equal(plan.Requests[0].Message, next.Requests[0].Message))
	}
	view, err := bitcoin.View(acc, i)
	require.NoError(t, err)
	var body vectorBody
	require.NoError(t, json.Unmarshal(view.Body, &body))
	require.Equal(t, uint32(123), body.Action.Inputs[0].Sequence)
	require.Equal(t, "998000", body.Action.Fee)
	require.Len(t, body.Action.Outputs, 3)
	for j, out := range p.Outputs {
		require.Equal(t, hex.EncodeToString(out.ScriptPubKey), body.Action.Outputs[j].ScriptPubKey)
		require.Nil(t, body.Action.Outputs[j].Address)
	}
	assembled, err := bitcoin.Assemble(i, plan, signBitcoinPlan(t, plan))
	require.NoError(t, err)
	tx := deserializeBitcoinTx(t, assembled.Raw)
	require.Equal(t, p.Version, tx.Version)
	require.Equal(t, p.LockTime, tx.LockTime)
	require.Equal(t, p.Inputs[0].Sequence, tx.TxIn[0].Sequence)
	for j, out := range p.Outputs {
		require.Equal(t, out.ScriptPubKey, tx.TxOut[j].PkScript)
		require.Equal(t, int64(out.Amount), tx.TxOut[j].Value)
	}
	fetcher := txscript.NewMultiPrevOutFetcher(nil)
	fetcher.AddPrevOut(tx.TxIn[0].PreviousOutPoint, wire.NewTxOut(int64(p.Inputs[0].Amount), p.Inputs[0].ScriptPubKey))
	engine, err := txscript.NewEngine(
		p.Inputs[0].ScriptPubKey,
		tx,
		0,
		txscript.StandardVerifyFlags,
		nil,
		txscript.NewTxSigHashes(tx, fetcher),
		int64(p.Inputs[0].Amount),
		fetcher,
	)
	require.NoError(t, err)
	require.NoError(t, engine.Execute())
}

func TestTransactionAdmissionBoundaries(t *testing.T) {
	t.Parallel()

	acc := gAccount(t, protocol.AddressFormatP2WPKH)
	gid := "bip122:000000000019d6689c085ae165831e93"
	input := bitcoin.Input{
		TxID:         fmt.Sprintf("%064x", 1),
		Amount:       1000000,
		ScriptPubKey: mustDecodeHex("0014751e76e8199196d454941c45d1b3a323f1433bd6"),
		Sequence:     1,
	}
	base := bitcoin.TransactionParams{
		Version: 2,
		Inputs:  []bitcoin.Input{input},
		Outputs: []bitcoin.Output{{Amount: 1000, ScriptPubKey: []byte{0x51}}},
	}
	for _, tc := range []struct {
		name   string
		mutate func(*bitcoin.TransactionParams)
	}{
		{"foreign", func(p *bitcoin.TransactionParams) { p.Inputs[0].ScriptPubKey = []byte{0x51} }},
		{"duplicate", func(p *bitcoin.TransactionParams) { p.Inputs = append(p.Inputs, p.Inputs[0]) }},
		{"wire overflow", func(p *bitcoin.TransactionParams) { p.Inputs[0].Amount = math.MaxUint64 }},
		{"input sum overflow", func(p *bitcoin.TransactionParams) {
			p.Inputs[0].Amount = math.MaxInt64
			p.Inputs = append(p.Inputs, p.Inputs[0], p.Inputs[0])
			p.Inputs[1].Vout = 1
			p.Inputs[2].Vout = 2
		}},
		{"output sum overflow", func(p *bitcoin.TransactionParams) {
			p.Outputs = []bitcoin.Output{{Amount: math.MaxInt64}, {Amount: math.MaxInt64}, {Amount: math.MaxInt64}}
		}},
		{"size", func(p *bitcoin.TransactionParams) {
			p.Outputs = []bitcoin.Output{{ScriptPubKey: append([]byte{0x6a}, make([]byte, 100000)...)}}
		}},
		{"count", func(p *bitcoin.TransactionParams) { p.Inputs = make([]bitcoin.Input, 501) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := base
			p.Inputs = append([]bitcoin.Input(nil), base.Inputs...)
			tc.mutate(&p)
			i, err := bitcoin.NewIntent(gid, p)
			if err == nil {
				_, err = bitcoin.Prepare(acc, i)
			}
			require.Error(t, err)
		})
	}
	// Inclusive 500-input boundary and the CompactSize transition both sign.
	for _, count := range []int{252, 253, 500} {
		t.Run(fmt.Sprintf("inputs_%d", count), func(t *testing.T) {
			t.Parallel()

			p := base
			p.Inputs = make([]bitcoin.Input, count)
			for j := range p.Inputs {
				p.Inputs[j] = input
				p.Inputs[j].Vout = uint32(j)
			}
			i, err := bitcoin.NewIntent(gid, p)
			require.NoError(t, err)
			plan, err := bitcoin.Prepare(acc, i)
			require.NoError(t, err)
			require.Len(t, plan.Requests, count)
		})
	}
	// Untrusted decode budget is checked before canonical parsing.
	_, err := bitcoin.DecodeTransaction(make([]byte, chain.MaxIntentPayloadBytes+1))
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
	p := base
	p.Outputs = []bitcoin.Output{{ScriptPubKey: make([]byte, chain.MaxIntentPayloadBytes+1)}}
	_, err = bitcoin.EncodeTransaction(p)
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

func TestTransactionSizeAndAddressOutputs(t *testing.T) {
	t.Parallel()

	acc := gAccount(t, protocol.AddressFormatP2WPKH)
	gid := "bip122:000000000019d6689c085ae165831e93"
	p := bitcoin.TransactionParams{
		Version: -1,
		Inputs: []bitcoin.Input{
			{
				TxID:         fmt.Sprintf("%064x", 1),
				Amount:       1000000,
				ScriptPubKey: mustDecodeHex("0014751e76e8199196d454941c45d1b3a323f1433bd6"),
			},
		},
	}
	for _, length := range []int{99908, 99909} {
		p.Outputs = []bitcoin.Output{{ScriptPubKey: append([]byte{0x6a}, make([]byte, length-1)...)}}
		i, err := bitcoin.NewIntent(gid, p)
		require.NoError(t, err)
		view, err := bitcoin.View(acc, i)
		if length == 99909 {
			require.Error(t, err)

			continue
		}
		require.NoError(t, err)
		var body vectorBody
		require.NoError(t, json.Unmarshal(view.Body, &body))
		require.Equal(t, 100000, body.Action.Vsize)
		plan, err := bitcoin.Prepare(acc, i)
		require.NoError(t, err)
		assembled, err := bitcoin.Assemble(i, plan, signBitcoinPlan(t, plan))
		require.NoError(t, err)
		tx := deserializeBitcoinTx(t, assembled.Raw)
		require.LessOrEqual(t, (3*tx.SerializeSizeStripped()+tx.SerializeSize()+3)/4, 100000)
	}
	p.Outputs = []bitcoin.Output{
		{Amount: 1000, ScriptPubKey: p.Inputs[0].ScriptPubKey},
		{Amount: 2000, ScriptPubKey: mustDecodeHex("76a914000000000000000000000000000000000000000088ac")},
		{Amount: 1000, ScriptPubKey: p.Inputs[0].ScriptPubKey},
		{
			Amount:       1000,
			ScriptPubKey: mustDecodeHex("210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac"),
		},
		{
			Amount:       1000,
			ScriptPubKey: mustDecodeHex("00210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179851ae"),
		},
	}
	i, err := bitcoin.NewIntent(gid, p)
	require.NoError(t, err)
	view, err := bitcoin.View(acc, i)
	require.NoError(t, err)
	var body vectorBody
	require.NoError(t, json.Unmarshal(view.Body, &body))
	require.Len(t, body.Action.Outputs, 5)
	require.NotNil(t, body.Action.Outputs[0].Address)
	require.NotNil(t, body.Action.Outputs[1].Address)
	require.NotEqual(t, *body.Action.Outputs[0].Address, *body.Action.Outputs[1].Address)
	require.Equal(t, body.Action.Outputs[0], body.Action.Outputs[2])
	require.Nil(t, body.Action.Outputs[3].Address, "a bare public key is not a P2PKH destination")
	require.Nil(t, body.Action.Outputs[4].Address, "a multisig participant is not the output destination")
}

func TestTransactionNestedOwnership(t *testing.T) {
	t.Parallel()

	acc := gAccount(t, protocol.AddressFormatP2SH)
	own := mustDecodeHex("a914bcfeb728b584253d5f3f70bcb780e9ef218a68f487")
	p := bitcoin.TransactionParams{
		Version: 2,
		Inputs: []bitcoin.Input{
			{TxID: fmt.Sprintf("%064x", 2), Amount: 100000, ScriptPubKey: own, Sequence: 0xffffffff},
		},
		Outputs: []bitcoin.Output{{Amount: 90000, ScriptPubKey: own}},
	}
	gid := "bip122:000000000019d6689c085ae165831e93"
	i, err := bitcoin.NewIntent(gid, p)
	require.NoError(t, err)
	plan, err := bitcoin.Prepare(acc, i)
	require.NoError(t, err)
	assembled, err := bitcoin.Assemble(i, plan, signBitcoinPlan(t, plan))
	require.NoError(t, err)
	tx := deserializeBitcoinTx(t, assembled.Raw)
	fetcher := txscript.NewMultiPrevOutFetcher(nil)
	fetcher.AddPrevOut(tx.TxIn[0].PreviousOutPoint, wire.NewTxOut(100000, own))
	engine, err := txscript.NewEngine(
		own,
		tx,
		0,
		txscript.StandardVerifyFlags,
		nil,
		txscript.NewTxSigHashes(tx, fetcher),
		100000,
		fetcher,
	)
	require.NoError(t, err)
	require.NoError(t, engine.Execute())
	// Same key but the other account format is not an admitted input.
	p.Inputs[0].ScriptPubKey = mustDecodeHex("0014751e76e8199196d454941c45d1b3a323f1433bd6")
	i, err = bitcoin.NewIntent(gid, p)
	require.NoError(t, err)
	_, err = bitcoin.Prepare(acc, i)
	require.ErrorIs(t, err, chain.ErrInputForeign)
}

func TestTransferKeepsFixedWireFields(t *testing.T) {
	t.Parallel()

	vector := loadViewVector(t)
	params := transferParamsFromVector(t)
	intent, err := bitcoin.NewIntent(vector.ChainGID, params)
	require.NoError(t, err)
	for index := range params.Inputs {
		params.Inputs[index].Sequence = uint32(index)
	}
	modified, err := bitcoin.NewIntent(vector.ChainGID, params)
	require.NoError(t, err)
	require.Equal(t, intent.Payload, modified.Payload)

	account := viewAccount(t)
	plan, err := bitcoin.Prepare(account, modified)
	require.NoError(t, err)
	assembled, err := bitcoin.Assemble(modified, plan, signBitcoinPlan(t, plan))
	require.NoError(t, err)
	tx := deserializeBitcoinTx(t, assembled.Raw)
	require.Equal(t, int32(2), tx.Version)
	require.Zero(t, tx.LockTime)
	for _, input := range tx.TxIn {
		require.Equal(t, uint32(0xfffffffd), input.Sequence)
	}
}
