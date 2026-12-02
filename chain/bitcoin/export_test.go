package bitcoin

import (
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

// ComputeSighashForInput exposes the package's BIP-143 boundary to black-box tests.
func ComputeSighashForInput(tx *wire.MsgTx, idx int, scriptCode []byte, amount int64,
	sigHashes *txscript.TxSigHashes) ([]byte, error) {
	return sighashForInput(tx, idx, scriptCode, amount, sigHashes)
}
