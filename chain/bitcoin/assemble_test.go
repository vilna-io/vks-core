package bitcoin_test

import (
	"bytes"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/bitcoin"
)

type bitcoinSpend struct {
	format   protocol.AddressFormat
	intent   chain.Intent
	txIntent bitcoin.TxIntent
	plan     chain.SigningPlan
	sigs     []chain.Signature
}

type derSignature struct {
	R *big.Int
	S *big.Int
}

func newBitcoinSpend(t *testing.T, format protocol.AddressFormat) bitcoinSpend {
	t.Helper()

	account := gAccount(t, format)
	vector := loadViewVector(t)
	inputs := inputsFromVector(vector)

	ownScript, err := bitcoin.ScriptPubKeyOf(account)
	require.NoError(t, err)
	for idx := range inputs {
		inputs[idx].ScriptPubKey = ownScript
	}

	txIntent := bitcoin.TxIntent{
		Inputs: inputs,
		To:     vector.To,
		Amount: vector.Amount,
		Change: vector.Change,
	}
	payload, err := bitcoin.EncodeIntent(txIntent)
	require.NoError(t, err)

	intent := chain.Intent{
		ChainGID: vector.ChainGID,
		Kind:     bitcoin.ActionTransfer.Kind(),
		Payload:  payload,
	}
	plan, err := bitcoin.Prepare(account, intent)
	require.NoError(t, err)

	return bitcoinSpend{
		format:   format,
		intent:   intent,
		txIntent: txIntent,
		plan:     plan,
		sigs:     signBitcoinPlan(t, plan),
	}
}

func signBitcoinPlan(t *testing.T, plan chain.SigningPlan) []chain.Signature {
	t.Helper()

	privateKey := secp256k1.PrivKeyFromBytes(append(make([]byte, 31), 1))
	require.Equal(t, gPublicKeyHex, hex.EncodeToString(privateKey.PubKey().SerializeUncompressed()))

	sigs := make([]chain.Signature, len(plan.Requests))
	for idx, request := range plan.Requests {
		sigs[idx] = chain.Signature{
			Index: request.Index,
			Value: dcrecdsa.Sign(privateKey, request.Message).Serialize(),
		}
	}

	return sigs
}

func deserializeBitcoinTx(t *testing.T, raw []byte) *wire.MsgTx {
	t.Helper()

	tx := wire.NewMsgTx(0)
	require.NoError(t, tx.Deserialize(bytes.NewReader(raw)))

	return tx
}

func TestAssembleP2WPKHVerifiesEveryInput(t *testing.T) {
	t.Parallel()

	spend := newBitcoinSpend(t, protocol.AddressFormatP2WPKHTestnet)
	assembled, err := bitcoin.Assemble(spend.intent, spend.plan, spend.sigs)
	require.NoError(t, err)
	require.Equal(t, chain.FormTransaction, assembled.Form,
		"Bitcoin has no ingredient form: every assembled plan signs a broadcast-ready transaction")

	tx := deserializeBitcoinTx(t, assembled.Raw)
	require.Equal(t, tx.TxHash().String(), assembled.TxID)
	require.Len(t, tx.TxIn, len(spend.txIntent.Inputs))

	fetcher := txscript.NewMultiPrevOutFetcher(nil)
	for idx, input := range spend.txIntent.Inputs {
		fetcher.AddPrevOut(tx.TxIn[idx].PreviousOutPoint, &wire.TxOut{
			Value:    int64(input.Amount),
			PkScript: input.ScriptPubKey,
		})
	}
	sigHashes := txscript.NewTxSigHashes(tx, fetcher)

	for idx, input := range spend.txIntent.Inputs {
		require.Empty(t, tx.TxIn[idx].SignatureScript)
		require.Len(t, tx.TxIn[idx].Witness, 2)
		require.GreaterOrEqual(t, len(tx.TxIn[idx].Witness[0]), 71)
		require.LessOrEqual(t, len(tx.TxIn[idx].Witness[0]), 73)
		require.Len(t, tx.TxIn[idx].Witness[1], 33)

		engine, err := txscript.NewEngine(
			input.ScriptPubKey,
			tx,
			idx,
			txscript.StandardVerifyFlags,
			nil,
			sigHashes,
			int64(input.Amount),
			fetcher,
		)
		require.NoError(t, err)
		require.NoError(t, engine.Execute(), "input %d", idx)
	}
}

func TestAssembleP2SHP2WPKHVerifiesEveryInput(t *testing.T) {
	t.Parallel()

	spend := newBitcoinSpend(t, protocol.AddressFormatP2SHTestnet)
	assembled, err := bitcoin.Assemble(spend.intent, spend.plan, spend.sigs)
	require.NoError(t, err)
	require.Equal(t, chain.FormTransaction, assembled.Form,
		"Bitcoin has no ingredient form: every assembled plan signs a broadcast-ready transaction")

	tx := deserializeBitcoinTx(t, assembled.Raw)
	require.Equal(t, tx.TxHash().String(), assembled.TxID)
	require.Len(t, tx.TxIn, len(spend.txIntent.Inputs))

	wantScriptSig := mustDecodeHex("160014751e76e8199196d454941c45d1b3a323f1433bd6")
	fetcher := txscript.NewMultiPrevOutFetcher(nil)
	for idx, input := range spend.txIntent.Inputs {
		fetcher.AddPrevOut(tx.TxIn[idx].PreviousOutPoint, &wire.TxOut{
			Value:    int64(input.Amount),
			PkScript: input.ScriptPubKey,
		})
	}
	sigHashes := txscript.NewTxSigHashes(tx, fetcher)

	for idx, input := range spend.txIntent.Inputs {
		require.Equal(t, wantScriptSig, tx.TxIn[idx].SignatureScript)
		require.Len(t, tx.TxIn[idx].Witness, 2)
		require.GreaterOrEqual(t, len(tx.TxIn[idx].Witness[0]), 71)
		require.LessOrEqual(t, len(tx.TxIn[idx].Witness[0]), 73)
		require.Len(t, tx.TxIn[idx].Witness[1], 33)

		engine, err := txscript.NewEngine(
			input.ScriptPubKey,
			tx,
			idx,
			txscript.StandardVerifyFlags,
			nil,
			sigHashes,
			int64(input.Amount),
			fetcher,
		)
		require.NoError(t, err)
		require.NoError(t, engine.Execute(), "input %d", idx)
	}
}

func TestAssembleRefusesReorderedSignatures(t *testing.T) {
	t.Parallel()

	spend := newBitcoinSpend(t, protocol.AddressFormatP2WPKHTestnet)
	spend.sigs[0].Index, spend.sigs[1].Index = spend.sigs[1].Index, spend.sigs[0].Index

	_, err := bitcoin.Assemble(spend.intent, spend.plan, spend.sigs)
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrAssemblyFailed)
}

func TestAssembleRefusesDuplicateIndex(t *testing.T) {
	t.Parallel()

	spend := newBitcoinSpend(t, protocol.AddressFormatP2WPKHTestnet)
	spend.sigs[1].Index = spend.sigs[0].Index

	_, err := bitcoin.Assemble(spend.intent, spend.plan, spend.sigs)
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrSignatureIndexDuplicated)
}

func TestAssembleRefusesWrongIntent(t *testing.T) {
	t.Parallel()

	spend := newBitcoinSpend(t, protocol.AddressFormatP2WPKHTestnet)
	spend.txIntent.Amount--
	payload, err := bitcoin.EncodeIntent(spend.txIntent)
	require.NoError(t, err)
	spend.intent.Payload = payload

	_, err = bitcoin.Assemble(spend.intent, spend.plan, spend.sigs)
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrPlanMismatch)
}

func TestAssembleRefusesHighS(t *testing.T) {
	t.Parallel()

	spend := newBitcoinSpend(t, protocol.AddressFormatP2WPKHTestnet)

	var signature derSignature
	rest, err := asn1.Unmarshal(spend.sigs[0].Value, &signature)
	require.NoError(t, err)
	require.Empty(t, rest)
	signature.S = new(big.Int).Sub(secp256k1.Params().N, signature.S)
	spend.sigs[0].Value, err = asn1.Marshal(signature)
	require.NoError(t, err)

	_, err = bitcoin.Assemble(spend.intent, spend.plan, spend.sigs)
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrAssemblyFailed)
}

func TestVirtualSizeMatchesAssembledTransaction(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		format protocol.AddressFormat
	}{
		{name: "native P2WPKH", format: protocol.AddressFormatP2WPKHTestnet},
		{name: "nested P2SH-P2WPKH", format: protocol.AddressFormatP2SHTestnet},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			spend := newBitcoinSpend(t, tc.format)
			assembled, err := bitcoin.Assemble(spend.intent, spend.plan, spend.sigs)
			require.NoError(t, err)

			tx := deserializeBitcoinTx(t, assembled.Raw)
			weight := tx.SerializeSizeStripped()*3 + tx.SerializeSize()
			got := (weight + 3) / 4
			want := bitcoin.VirtualSize(spend.txIntent, spend.format)

			// The estimate assumes the longest signature, 72 bytes; a
			// low-S DER signature is 70 to 72, so each input's witness can
			// come out up to two bytes shorter. The allowance is therefore
			// per input -- 2n witness bytes, n/2 vbytes -- plus the vbyte
			// the ceiling division can add. A single vbyte was the same
			// number only because this fixture has two inputs.
			perInputAllowance := float64(2*len(spend.txIntent.Inputs)) / 4
			require.InDelta(t, want, got, perInputAllowance+1,
				"estimated vsize %d differs from assembled vsize %d by more than the DER-length allowance",
				want,
				got,
			)
			require.GreaterOrEqual(t, want, got,
				"the estimate must never understate the assembled size: a fee rate reported "+
					"against too small a vsize reads higher than the transaction actually pays")
		})
	}
}
