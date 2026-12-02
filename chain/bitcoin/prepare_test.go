package bitcoin_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/chain/bitcoin"
)

type bip143PrevOutput struct {
	Amount          int64  `json:"amount_sat"`
	ScriptPubKeyHex string `json:"script_pub_key_hex"`
}

type bip143Vector struct {
	TransactionHex string             `json:"transaction_hex"`
	InputIndex     int                `json:"input_index"`
	Amount         int64              `json:"amount_sat"`
	ScriptCodeHex  string             `json:"script_code_hex"`
	SigHashHex     string             `json:"sighash_hex"`
	PreviousOutput []bip143PrevOutput `json:"previous_outputs"`
}

func loadBIP143Vector(t *testing.T) bip143Vector {
	t.Helper()

	raw, err := os.ReadFile("testdata/vectors/bip143_p2wpkh.json")
	require.NoError(t, err)

	var vector bip143Vector
	require.NoError(t, json.Unmarshal(raw, &vector))

	return vector
}

func TestSighashMatchesBIP143Vector(t *testing.T) {
	t.Parallel()

	vector := loadBIP143Vector(t)
	raw := mustDecodeHex(vector.TransactionHex)

	tx := wire.NewMsgTx(0)
	require.NoError(t, tx.Deserialize(bytes.NewReader(raw)))
	require.Len(t, tx.TxIn, len(vector.PreviousOutput))

	fetcher := txscript.NewMultiPrevOutFetcher(nil)
	for idx, previous := range vector.PreviousOutput {
		fetcher.AddPrevOut(tx.TxIn[idx].PreviousOutPoint, &wire.TxOut{
			Value:    previous.Amount,
			PkScript: mustDecodeHex(previous.ScriptPubKeyHex),
		})
	}

	sigHashes := txscript.NewTxSigHashes(tx, fetcher)
	got, err := bitcoin.ComputeSighashForInput(
		tx,
		vector.InputIndex,
		mustDecodeHex(vector.ScriptCodeHex),
		vector.Amount,
		sigHashes,
	)
	require.NoError(t, err)
	require.Equal(t, vector.SigHashHex, hex.EncodeToString(got))
}

func TestPrepareProducesOneDigestPerInput(t *testing.T) {
	t.Parallel()

	vector := loadViewVector(t)
	intent := viewIntent(t, vector, bitcoin.ActionTransfer.Kind(), vector.Amount, vector.Change)

	plan, err := bitcoin.Prepare(viewAccount(t), intent)
	require.NoError(t, err)
	require.Len(t, plan.Requests, 2)
	require.Equal(t, 0, plan.Requests[0].Index)
	require.Equal(t, "input 0", plan.Requests[0].Label)
	require.Len(t, plan.Requests[0].Message, 32)
	require.Equal(t, 1, plan.Requests[1].Index)
	require.Equal(t, "input 1", plan.Requests[1].Label)
	require.Len(t, plan.Requests[1].Message, 32)
	require.False(t, bytes.Equal(plan.Requests[0].Message, plan.Requests[1].Message),
		"two distinct outpoints produced the same BIP-143 digest")
}
