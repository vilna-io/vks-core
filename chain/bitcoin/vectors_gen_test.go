package bitcoin_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	decredsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/bitcoin"
)

// Regenerate vectors from constructors and fixed inputs, never by hand.
// Normal test runs compare bytes; -update writes changed fixtures.

// The -update flag is the package-level option the vector rule names; a
// flag var is the idiom flag.Bool requires.
//
//nolint:gochecknoglobals // package-level flag option, the idiom flag.Bool requires
var updateVectors = flag.Bool("update", false,
	"rewrite testdata/vectors/*.json from the family's constructors")

// TestVectorFilesRegenerateByteForByte rebuilds bitcoin_address.json,
// bip143_p2wpkh.json and view.json from the same constructors the
// package's own reproduction tests drive, and refuses anything but a
// byte-for-byte match with the committed files.
func TestVectorFilesRegenerateByteForByte(t *testing.T) {
	t.Parallel()

	files, err := buildVectorFiles(t)
	require.NoError(t, err,
		"building the vectors: %v", err)

	for _, file := range files {
		path := filepath.Join("testdata", "vectors", file.name)

		if *updateVectors {
			// Writing testdata/vectors is this flag's whole job; mode 0644
			// keeps the rewritten files identical in permissions to the
			// committed ones.
			require.NoError(t, os.WriteFile(path, file.content, 0o644),
				"writing %s", path)
		}

		committed, err := os.ReadFile(path)
		require.NoError(t, err,
			"reading %s: %v", path, err)

		require.True(t, bytes.Equal(committed, file.content),
			"%s does not regenerate byte for byte: run "+
				"`go test ./... -run TestVectorFilesRegenerateByteForByte -update` "+
				"and review the diff -- a changed vector is a deliberate vector change, "+
				"never a hand edit", path)
	}
}

// vectorFile is one output file: its name under testdata/vectors/ and the
// exact bytes it must carry.
type vectorFile struct {
	name    string
	content []byte
}

// buildVectorFiles runs the three producers. Each builds its file from the
// package's public constructors (DeriveAddress, ScriptPubKeyOf,
// ComputeSighashForInput, View) over the demo fixtures the reproduction
// tests use -- the view transfer here is the same fixture view_test.go
// pins its vector against.
func buildVectorFiles(t *testing.T) ([]vectorFile, error) {
	t.Helper()

	address, err := buildAddressVector(t)
	if err != nil {
		return nil, fmt.Errorf("bitcoin_address.json: %w", err)
	}

	bip143, err := buildBIP143Vector()
	if err != nil {
		return nil, fmt.Errorf("bip143_p2wpkh.json: %w", err)
	}

	view, err := buildViewVector(t)
	if err != nil {
		return nil, fmt.Errorf("view.json: %w", err)
	}

	return []vectorFile{
		{name: "bitcoin_address.json", content: address},
		{name: "bip143_p2wpkh.json", content: bip143},
		{name: "view.json", content: view},
	}, nil
}

// The prose fields the vector files carry. The notes are part of the
// recorded bytes, so the generator owns them as literals -- reproducing the
// committed files byte for byte, including their history.

const addressVectorNote = "Public key -> Bitcoin address vectors for chain/bitcoin.DeriveAddress " +
	"and ScriptPubKeyOf. The single key is the generator point G (private key 1), the same " +
	"65-byte uncompressed SEC1 public key as chain/evm's evm_address.json case 1. Every address " +
	"and script_pub_key_hex was produced by the vks-lab reference implementation " +
	"cryptostd/bitcoin_address.FromPublicKey -- a code path outside this repository, with its " +
	"own validation layer -- and the P2WPKH mainnet value additionally equals the canonical " +
	"BIP-173 vector for G, bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4, which anchors the rest: " +
	"both networks share one hash160 payload, and each P2SH value is hash160 of the P2WPKH " +
	"scriptPubKey, so its payload is bcfeb728... rather than the key hash 751e76e8... itself. " +
	"script_pub_key_hex is recorded for the two input kinds this module supports (P2WPKH and " +
	"P2SH-P2WPKH); the test also derives each script back to its address and each address back " +
	"to its script."

const bip143VectorNote = "BIP143 Native P2WPKH example; the sighash is the published " +
	"SIGHASH_ALL digest for input 1."

const viewVectorNote = "The one JSON view View renders for this fixture's testnet4 transfer, " +
	"in the bitcoin member's shape (signer contract 0.8.0, BitcoinTransactionView): family, " +
	"inputs, outputs, fee, vsize, network. The account is key G (the address vectors' key); both " +
	"inputs spend its P2WPKH outputs; the recipient is a foreign testnet address, and the " +
	"change goes back to the account's own p2wpkh-testnet address. The txids are well-formed " +
	"64-hex placeholders -- View renders, it does not resolve UTXOs. value and fee carry no " +
	"unit suffix -- the unit is satoshi, fixed by this family, not by the field name. The fee " +
	"is 400000 - 300000 - 98000 = 2000 sat. vsize is VirtualSize's estimate for this transfer's " +
	"two P2WPKH inputs and two outputs, the same number the relay-fee floor checked."

// generatorPublicKey derives the vector key from its scalar with dcrd, the
// implementation secp256k1 is built on: the generator point, private key 1.
func generatorPublicKey() []byte {
	raw := make([]byte, decredsecp.PrivKeyBytesLen)
	raw[decredsecp.PrivKeyBytesLen-1] = 1

	return decredsecp.PrivKeyFromBytes(raw).PubKey().SerializeUncompressed()
}

// addressVectorCases are the four recorded cases: the name literal and the
// protocol format, whose address and script the family's own constructors
// produce. Any mismatch with the committed file is exactly what the
// byte-for-byte check exists to surface.
func addressVectorCases() []struct {
	name   string
	format protocol.AddressFormat
} {
	return []struct {
		name   string
		format protocol.AddressFormat
	}{
		{"P2WPKH, mainnet", protocol.AddressFormatP2WPKH},
		{"P2SH-P2WPKH, mainnet", protocol.AddressFormatP2SH},
		{"P2WPKH, testnet (testnet3, testnet4 and signet share the encoding)", protocol.AddressFormatP2WPKHTestnet},
		{"P2SH-P2WPKH, testnet", protocol.AddressFormatP2SHTestnet},
	}
}

// addressVectorFile mirrors bitcoin_address.json's shape; the field order is
// the wire order.
type addressVectorFileOut struct {
	Note         string                    `json:"note"`
	PublicKeyHex string                    `json:"public_key_hex"`
	Cases        []addressVectorCaseOutput `json:"cases"`
}

type addressVectorCaseOutput struct {
	Name            string `json:"name"`
	Format          string `json:"format"`
	Address         string `json:"address"`
	ScriptPubKeyHex string `json:"script_pub_key_hex"`
}

func buildAddressVector(t *testing.T) ([]byte, error) {
	t.Helper()

	pub := generatorPublicKey()

	file := addressVectorFileOut{
		Note:         addressVectorNote,
		PublicKeyHex: hex.EncodeToString(pub),
	}

	for _, tc := range addressVectorCases() {
		acc, err := chain.NewAccount(tc.format, pub)
		if err != nil {
			return nil, fmt.Errorf("building the account for %s: %w", tc.format, err)
		}

		addr, err := bitcoin.DeriveAddress(acc)
		if err != nil {
			return nil, fmt.Errorf("deriving the address for %s: %w", tc.format, err)
		}

		script, err := bitcoin.ScriptPubKeyOf(acc)
		if err != nil {
			return nil, fmt.Errorf("deriving the script for %s: %w", tc.format, err)
		}

		name := vectorFormatName(tc.format)
		if name == "" {
			return nil, fmt.Errorf("no vector name for format %q", tc.format)
		}

		file.Cases = append(file.Cases, addressVectorCaseOutput{
			Name:            tc.name,
			Format:          name,
			Address:         addr,
			ScriptPubKeyHex: hex.EncodeToString(script),
		})
	}

	return marshalVectorJSON(file)
}

// bip143VectorFile mirrors bip143_p2wpkh.json's shape.
type bip143VectorFile struct {
	Note            string             `json:"note"`
	TransactionHex  string             `json:"transaction_hex"`
	InputIndex      int                `json:"input_index"`
	Amount          int64              `json:"amount_sat"`
	ScriptCodeHex   string             `json:"script_code_hex"`
	SigHashHex      string             `json:"sighash_hex"`
	PreviousOutputs []bip143PrevoutRow `json:"previous_outputs"`
}

type bip143PrevoutRow struct {
	Amount          int64  `json:"amount_sat"`
	ScriptPubKeyHex string `json:"script_pub_key_hex"`
}

// The published example's own values, transcribed once: the transaction and
// its two prevouts are the inputs, and the sighash the file records is what
// the package's BIP-143 boundary computes from them.
const (
	bip143TransactionHex = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000"
	bip143InputIndex     = 1
	bip143AmountSat      = 600000000
	bip143ScriptCodeHex  = "76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac"
)

// buildBIP143Vector rebuilds the recorded sighash from the published
// example's inputs through the package's exported BIP-143 boundary -- the
// same road prepare_test.go takes. The digest is the output; everything
// else is the input, so a change to the digest computation reaches the diff
// instead of silently agreeing with a hand-copied hex string.
func buildBIP143Vector() ([]byte, error) {
	raw, err := hex.DecodeString(bip143TransactionHex)
	if err != nil {
		return nil, fmt.Errorf("decoding transaction_hex: %w", err)
	}

	tx := wire.NewMsgTx(0)

	err = tx.Deserialize(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("deserializing the vector transaction: %w", err)
	}

	// The published example's two prevouts, in the transaction's own input
	// order: the fetcher they feed is what the digest computation reads the
	// committed amounts from.
	previousOutputs := []bip143PrevoutRow{
		{
			Amount:          625000000,
			ScriptPubKeyHex: "2103c9f4836b9a4f77fc0d81f7bcb01b7f1b35916864b9476c241ce9fc198bd25432ac",
		},
		{
			Amount:          600000000,
			ScriptPubKeyHex: "00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1",
		},
	}

	if len(tx.TxIn) != len(previousOutputs) {
		return nil, fmt.Errorf("the vector transaction has %d inputs, the prevout list has %d",
			len(tx.TxIn), len(previousOutputs))
	}

	fetcher := txscript.NewMultiPrevOutFetcher(nil)
	for idx, previous := range previousOutputs {
		script, err := hex.DecodeString(previous.ScriptPubKeyHex)
		if err != nil {
			return nil, fmt.Errorf("decoding prevout %d script: %w", idx, err)
		}

		fetcher.AddPrevOut(tx.TxIn[idx].PreviousOutPoint, &wire.TxOut{
			Value:    previous.Amount,
			PkScript: script,
		})
	}

	scriptCode, err := hex.DecodeString(bip143ScriptCodeHex)
	if err != nil {
		return nil, fmt.Errorf("decoding script_code_hex: %w", err)
	}

	digest, err := bitcoin.ComputeSighashForInput(
		tx,
		bip143InputIndex,
		scriptCode,
		bip143AmountSat,
		txscript.NewTxSigHashes(tx, fetcher),
	)
	if err != nil {
		return nil, fmt.Errorf("computing the BIP-143 digest: %w", err)
	}

	file := bip143VectorFile{
		Note:            bip143VectorNote,
		TransactionHex:  bip143TransactionHex,
		InputIndex:      bip143InputIndex,
		Amount:          bip143AmountSat,
		ScriptCodeHex:   bip143ScriptCodeHex,
		SigHashHex:      hex.EncodeToString(digest),
		PreviousOutputs: previousOutputs,
	}

	return marshalVectorJSON(file)
}

// viewInputRow is one top-level inputs entry of view.json: the payload's
// own field names, not the view body's.
type viewInputRow struct {
	TxID            string `json:"txid"`
	Vout            uint32 `json:"vout"`
	Amount          uint64 `json:"amount_sat"`
	ScriptPubKeyHex string `json:"script_pub_key_hex"`
}

// inputsFromRows decodes the generator's input literals into the family's
// Input form.
func inputsFromRows(rows []viewInputRow) []bitcoin.Input {
	inputs := make([]bitcoin.Input, 0, len(rows))
	for _, row := range rows {
		inputs = append(inputs, bitcoin.Input{
			TxID:         row.TxID,
			Vout:         row.Vout,
			Amount:       row.Amount,
			ScriptPubKey: mustDecodeHex(row.ScriptPubKeyHex),
		})
	}

	return inputs
}

// The demo transfer the view vector records: the same fixture view_test.go
// pins its body against.
const (
	demoChainGID  = "bip122:00000000da84f2bafbbc53dee25a72ae"
	demoRecipient = "tb1qp853dkl45a55qrps2yj3ruy666sne30tqt7ggg"
	demoAmountSat = uint64(300000)
	demoChangeSat = uint64(98000)
)

func demoInputs() []viewInputRow {
	return []viewInputRow{
		{
			TxID:            "8f907925d2ebe48765103e6845c06f1f1bb4f11335e59719cf0450d0d35d9b4a",
			Vout:            0,
			Amount:          150000,
			ScriptPubKeyHex: "0014751e76e8199196d454941c45d1b3a323f1433bd6",
		},
		{
			TxID:            "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456",
			Vout:            1,
			Amount:          250000,
			ScriptPubKeyHex: "0014751e76e8199196d454941c45d1b3a323f1433bd6",
		},
	}
}

// viewBodyInputRow and viewBodyOutputRow mirror the bitcoin member of the
// signer contract's TransactionView union (BitcoinTransactionView, contract
// 0.8.0) -- the JSON shape View's Body renders, decoded here so the "body"
// block below is View's own output re-marshalled, not a restated literal.
type viewBodyRow = vectorBody

// buildViewVector renders view.json in its committed hand-shaped form: the
// top-level scalar and inputs blocks are conventional indented JSON, and so
// is the body block -- but the body block is View's own output, decoded and
// re-marshalled through the same mustMarshalVector/indentBlock path the
// inputs block already uses, not a restated literal, so a relabelled or
// reordered field reaches the diff. The bytes accumulate by append, the
// root generator's own way of writing hand-shaped files.
func buildViewVector(t *testing.T) ([]byte, error) {
	t.Helper()

	payload, err := bitcoin.EncodeIntent(bitcoin.TxIntent{
		Inputs: inputsFromRows(demoInputs()),
		To:     demoRecipient,
		Amount: demoAmountSat,
		Change: demoChangeSat,
	})
	if err != nil {
		return nil, fmt.Errorf("encoding the demo intent: %w", err)
	}

	acc, err := chain.NewAccount(protocol.AddressFormatP2WPKHTestnet, generatorPublicKey())
	if err != nil {
		return nil, fmt.Errorf("building the demo account: %w", err)
	}

	view, err := (bitcoin.Family{}).View(acc, chain.Intent{
		ChainGID: demoChainGID,
		Kind:     bitcoin.ActionTransfer.Kind(),
		Payload:  payload,
	})
	if err != nil {
		return nil, fmt.Errorf("viewing the demo intent: %w", err)
	}

	var body viewBodyRow

	err = json.Unmarshal(view.Body, &body)
	if err != nil {
		return nil, fmt.Errorf("decoding View's body: %w", err)
	}

	out := make([]byte, 0, 2048)

	out = append(out, "{\n"...)
	out = append(out, ("  \"note\": " + jsonQuote(viewVectorNote) + ",\n")...)
	out = append(out, ("  \"chain_gid\": " + jsonQuote(demoChainGID) + ",\n")...)
	out = append(out, ("  \"public_key_hex\": " + jsonQuote(hex.EncodeToString(generatorPublicKey())) + ",\n")...)
	out = append(out, ("  \"inputs\": " + indentBlock(t, mustMarshalVector(demoInputs()), "  ") + ",\n")...)
	out = append(out, ("  \"to\": " + jsonQuote(demoRecipient) + ",\n")...)
	out = append(out, ("  \"amount_sat\": " + strconv.FormatUint(demoAmountSat, 10) + ",\n")...)
	out = append(out, ("  \"change_sat\": " + strconv.FormatUint(demoChangeSat, 10) + ",\n")...)
	out = append(out, ("  \"body\": " + indentBlock(t, mustMarshalVector(body), "  ") + "\n")...)
	out = append(out, "}\n"...)

	return out, nil
}

// marshalVectorJSON renders v the way every structured vector file is
// written: two-space indent, struct field order, HTML escaping off so
// characters like the notes' arrows survive verbatim, and one trailing
// newline.
func marshalVectorJSON(v any) ([]byte, error) {
	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")

	err := enc.Encode(v)
	if err != nil {
		return nil, fmt.Errorf("encoding vector JSON: %w", err)
	}

	return buf.Bytes(), nil
}

// mustMarshalVector is marshalVectorJSON for the hand-shaped blocks, where
// the value is a local struct that cannot fail to marshal.
func mustMarshalVector(v any) []byte {
	block, err := marshalVectorJSON(v)
	if err != nil {
		panic(fmt.Sprintf("vector fixture: marshalling %T: %v", v, err))
	}

	return block
}

// indentBlock indents every line of a marshalled JSON value by pad, except
// the first -- the opening brace sits on the key's own line -- and returns
// it without its trailing newline, ready to sit inside a parent object as
// the value of one key.
func indentBlock(t *testing.T, block []byte, pad string) string {
	t.Helper()

	lines := strings.Split(strings.TrimSuffix(string(block), "\n"), "\n")

	for i, line := range lines {
		if i > 0 && line != "" {
			lines[i] = pad + line
		}
	}

	return strings.Join(lines, "\n")
}

// jsonQuote quotes s as a JSON string with HTML escaping off -- the form
// every hand-shaped block in this generator needs.
func jsonQuote(s string) string {
	quoted, err := marshalVectorJSON(s)
	if err != nil {
		panic(fmt.Sprintf("vector fixture: quoting %q: %v", s, err))
	}

	return strings.TrimSuffix(string(quoted), "\n")
}
