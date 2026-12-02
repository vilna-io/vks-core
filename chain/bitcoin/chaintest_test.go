package bitcoin_test

import (
	"encoding/hex"
	"testing"

	btcaddress "github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	decredsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chaintest"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/bitcoin"
)

// This file runs the published conformance kit (chaintest.Run) against the
// real family, once per served testnet format -- p2wpkh-testnet and
// p2sh-testnet, the two formats a demo account holds. Every fixture value
// comes from the module's own vectors -- bitcoin_address.json for the
// account and its scripts, view.json for the transfer -- so the kit
// drives the same transaction the package's own reproduction tests pin, and
// nothing here restates a golden value by hand.
//
// The two fixtures differ in the account's format alone: the format decides
// the address the kit pins and the script every input must carry (input
// ownership is by account format), including the change
// output's.

// TestBitcoinConformsToTheSeamP2WPKHTestnet is the kit over a native
// P2WPKH testnet account.
func TestBitcoinConformsToTheSeamP2WPKHTestnet(t *testing.T) {
	t.Parallel()

	chaintest.Run(t, bitcoin.Family{},
		conformanceFixture(t, protocol.AddressFormatP2WPKHTestnet))
}

// TestBitcoinConformsToTheSeamP2SHP2WPKHTestnet is the kit over a nested
// P2SH-P2WPKH testnet account: same key, same networks, other SegWit form.
func TestBitcoinConformsToTheSeamP2SHP2WPKHTestnet(t *testing.T) {
	t.Parallel()

	chaintest.Run(t, bitcoin.Family{},
		conformanceFixture(t, protocol.AddressFormatP2SHTestnet))
}

// vectorFormatName is the address-vectors' format name for the protocol
// format the fixture is being built for.
func vectorFormatName(format protocol.AddressFormat) string {
	if format == protocol.AddressFormatP2WPKH {
		return "p2wpkh"
	}

	if format == protocol.AddressFormatP2SH {
		return "p2sh"
	}

	if format == protocol.AddressFormatP2WPKHTestnet {
		return "p2wpkh-testnet"
	}

	if format == protocol.AddressFormatP2SHTestnet {
		return "p2sh-testnet"
	}

	return ""
}

// conformanceFixture assembles the fixture for one account format from the
// vectors. The transfer params are the view vector's own values, with
// every input's script set to the account format's own script -- a no-op on
// the vector's p2wpkh values, the ownership rule the family enforces on
// p2sh. PayloadBindsChainGID is false: the BIP-143 sighash
// carries no network marker, so the kit's forged-wrapper check stages the
// fixture's ForeignGID -- a chain id outside this format's networks -- and
// demands the family's own network admission
// (chain.ErrChainGIDUnsupported), which admitAccount at the rebuild path
// answers. NewIntent still builds the payload FROM the admitted chain id,
// and Set.Resolve still admits it before the family is reached.
func conformanceFixture(t *testing.T, format protocol.AddressFormat) chaintest.Fixture {
	t.Helper()

	acct := vectorAddressCase(t, format)

	chainGID, params := vectorTransferParams(t, acct.ownScriptHex)

	// The scriptCode's key hash comes from the P2WPKH witness program
	// regardless of the account format: BIP-143 signs both SegWit forms
	// against the same P2PKH scriptCode over the key hash.
	p2wpkh := vectorAddressCase(t, protocol.AddressFormatP2WPKHTestnet)

	digests := independentDigests(t, params, acct.ownScriptHex, p2wpkh.ownScriptHex)

	// The signatures: made over the digests this file computes directly
	// from the wire transaction it builds itself -- the independent road,
	// not Prepare's output -- so the kit's assembly check verifies the plan
	// against digests no code in this package produced. The signing key is
	// the account's own (scalar 1, the generator point), asserted by
	// vectorAddressCase.
	priv := decredsecp.PrivKeyFromBytes(scalarOne())

	sigs := make([]chain.Signature, len(digests))
	for i, digest := range digests {
		sigs[i] = chain.Signature{Index: i, Value: dcrecdsa.Sign(priv, digest).Serialize()}
	}

	// RawTx stays nil on purpose: bitcoin's vectors pin addresses, BIP-143
	// digests and descriptions, never signed transactions, so the kit
	// checks the TxID only.
	return chaintest.Fixture{
		Format:               format,
		PublicKey:            acct.publicKey,
		Address:              acct.address,
		ChainGID:             chainGID,
		ForeignGID:           "eip155:11155111",
		Params:               params,
		ForeignParams:        chaintest.ForeignParams(),
		Signatures:           sigs,
		PayloadBindsChainGID: false,
	}
}

// vectorAccountCase is the address vector's case a fixture is built from:
// the account's key, its address in the case's format, and the script
// outputs paying it carry.
type vectorAccountCase struct {
	publicKey    []byte
	address      string
	ownScriptHex string
}

// vectorAddressCase reads the address vector's case for the given format.
// The private-key guard is the fixture's own honesty check: the signatures
// the fixture carries are made with scalar 1, and the file's key must be
// exactly that point -- a silent reorder or rekey would otherwise hand
// every signature the wrong key and fail the kit with a verification
// message instead of a fixture one.
func vectorAddressCase(t *testing.T, format protocol.AddressFormat) vectorAccountCase {
	t.Helper()

	vectors := loadAddressVectors(t)

	name := vectorFormatName(format)
	require.NotEmpty(t, name, "no address-vector name for format %q", format)

	// The file carries one key, recorded beside its cases. The fixture
	// signs with scalar 1, so the key the file pins must be the generator
	// point: derived here from the scalar with dcrd, the implementation
	// secp256k1 is built on.
	priv := decredsecp.PrivKeyFromBytes(scalarOne())
	require.Equal(t, vectors.PublicKeyHex,
		hex.EncodeToString(priv.PubKey().SerializeUncompressed()),
		"bitcoin_address.json's key must stay the generator point (private key 1): "+
			"the conformance fixture signs with that scalar")

	for _, tc := range vectors.Cases {
		if tc.Format == name {
			return vectorAccountCase{
				publicKey:    mustDecodeHex(vectors.PublicKeyHex),
				address:      tc.Address,
				ownScriptHex: tc.ScriptPubKeyHex,
			}
		}
	}

	require.FailNow(t, "bitcoin_address.json carries no case for the requested format", format)

	return vectorAccountCase{}
}

// vectorTransferParams reads the view vector and returns its chain id
// and the transfer it views, decoded into the family's own params type
// with every input carrying ownScriptHex -- the account format's own
// script. The values enter this file only once, as the vector's own bytes.
func vectorTransferParams(t *testing.T, ownScriptHex string) (string, bitcoin.TransferParams) {
	t.Helper()

	v := loadViewVector(t)

	inputs := inputsFromVector(v)
	for i := range inputs {
		inputs[i].ScriptPubKey = mustDecodeHex(ownScriptHex)
	}

	return v.ChainGID, bitcoin.TransferParams{
		To:     v.To,
		Amount: v.Amount,
		Inputs: inputs,
		Change: v.Change,
	}
}

// independentDigests rebuilds the unsigned transaction the params describe
// and computes one BIP-143 SIGHASH_ALL digest per input, with btcd
// primitives directly -- the machinery prepare_test.go pins against the
// published BIP-143 vector, stated here without calling the family's
// buildUnsigned. ownScriptHex is the account format's own script (the
// change output's); witnessProgramHex is the account key's P2WPKH witness
// program, whose payload is the key hash the BIP-143 scriptCode commits to
// for either SegWit form.
func independentDigests(t *testing.T, params bitcoin.TransferParams, ownScriptHex, witnessProgramHex string) [][]byte {
	t.Helper()

	testnet := &chaincfg.TestNet3Params

	toAddr, err := btcaddress.DecodeAddress(params.To, testnet)
	require.NoError(t, err,
		"test fixture: the vector recipient does not decode: %v", err)
	require.True(t, toAddr.IsForNet(testnet),
		"test fixture: the vector recipient is not a testnet address")

	toScript, err := txscript.PayToAddrScript(toAddr)
	require.NoError(t, err,
		"test fixture: building the recipient script: %v", err)

	tx := wire.NewMsgTx(2)

	fetcher := txscript.NewMultiPrevOutFetcher(nil)
	for _, input := range params.Inputs {
		hash, err := chainhash.NewHashFromStr(input.TxID)
		require.NoError(t, err,
			"test fixture: the vector txid does not decode: %v", err)

		outpoint := wire.OutPoint{Hash: *hash, Index: input.Vout}
		tx.AddTxIn(&wire.TxIn{
			PreviousOutPoint: outpoint,
			Sequence:         0xfffffffd, // BIP-125 opt-in replace-by-fee, as the family builds
		})
		fetcher.AddPrevOut(outpoint, &wire.TxOut{
			Value:    int64(input.Amount),
			PkScript: input.ScriptPubKey,
		})
	}

	tx.AddTxOut(wire.NewTxOut(int64(params.Amount), toScript))
	if params.Change > 0 {
		tx.AddTxOut(wire.NewTxOut(int64(params.Change), mustDecodeHex(ownScriptHex)))
	}

	// The scriptCode: OP_DUP OP_HASH160 <key hash> OP_EQUALVERIFY
	// OP_CHECKSIG, its key hash the payload of the account's P2WPKH witness
	// program. Built with txscript's builder, the same construction the
	// published BIP-143 vector pins.
	witnessProgram := mustDecodeHex(witnessProgramHex)
	require.Len(t, witnessProgram, 22,
		"test fixture: the address vector's P2WPKH script is not a witness program")

	scriptCode, err := txscript.NewScriptBuilder().
		AddOp(txscript.OP_DUP).
		AddOp(txscript.OP_HASH160).
		AddData(witnessProgram[2:]).
		AddOp(txscript.OP_EQUALVERIFY).
		AddOp(txscript.OP_CHECKSIG).
		Script()
	require.NoError(t, err,
		"test fixture: building the BIP-143 scriptCode: %v", err)

	sigHashes := txscript.NewTxSigHashes(tx, fetcher)

	digests := make([][]byte, 0, len(params.Inputs))
	for idx := range tx.TxIn {
		digest, err := txscript.CalcWitnessSigHash(
			scriptCode,
			sigHashes,
			txscript.SigHashAll,
			tx,
			idx,
			int64(params.Inputs[idx].Amount),
		)
		require.NoError(t, err,
			"test fixture: computing the BIP-143 digest for input %d: %v", idx, err)

		digests = append(digests, digest)
	}

	return digests
}

// scalarOne is the private key the fixture signs with: 32 bytes of one.
func scalarOne() []byte {
	raw := make([]byte, decredsecp.PrivKeyBytesLen)
	raw[decredsecp.PrivKeyBytesLen-1] = 1

	return raw
}
