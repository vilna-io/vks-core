package tron_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	decredsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
	"google.golang.org/protobuf/proto"

	"github.com/vilna-io/vks-core/chain/tron"
)

// Regenerate vectors from constructors and fixed inputs, never by hand.
// Normal test runs compare bytes; -update writes changed fixtures.

// The -update flag is the package-level option the vector rule names; a
// flag var is the idiom flag.Bool requires.
//
//nolint:gochecknoglobals // package-level flag option, the idiom flag.Bool requires
var updateVectors = flag.Bool("update", false,
	"rewrite testdata/vectors/*.json from the family's constructors")

// TestVectorFilesRegenerateByteForByte rebuilds tron_address.json,
// tron_raw_data.json and view.json from the same constructors the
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
// package's public constructors (DeriveAddress, BuildRawForTest's
// deterministic raw_data, View) over the demo fixtures the reproduction
// tests use -- demoIntent here is the same function intent_test.go pins its
// vector against.
func buildVectorFiles(t *testing.T) ([]vectorFile, error) {
	t.Helper()

	address, err := buildAddressVector()
	if err != nil {
		return nil, fmt.Errorf("tron_address.json: %w", err)
	}

	rawData, err := buildRawDataVector()
	if err != nil {
		return nil, fmt.Errorf("tron_raw_data.json: %w", err)
	}

	view, err := buildViewVector(t)
	if err != nil {
		return nil, fmt.Errorf("view.json: %w", err)
	}

	return []vectorFile{
		{name: "tron_address.json", content: address},
		{name: "tron_raw_data.json", content: rawData},
		{name: "view.json", content: view},
	}, nil
}

// The prose fields the vector files carry. The notes are part of the
// recorded bytes, so the generator owns them as literals -- reproducing the
// committed files byte for byte, including their history.

const addressVectorNote = "Public key -> Base58Check address vectors for chain/tron.DeriveAddress. " +
	"private_key_decimal is informational only (the test decodes public_key_hex directly, " +
	"never the private key) and records how each public key was produced: the SEC1 " +
	"uncompressed secp256k1 point for that private key. The cases reuse the same well-known " +
	"keys chain/evm/testdata/vectors/evm_address.json pins, so one account key's EVM and Tron " +
	"addresses stay cross-checkable by eye. Every address was independently re-derived outside " +
	"this module and outside gotron-sdk with the cryptostd/tron_address reference implementation " +
	"(vks-lab workspace; Base58Check via btcsuite's base58.CheckEncode over 0x41 || " +
	"Keccak-256(pub[1:])[12:]), which agreed byte-for-byte."

const rawDataVectorNote = "Real Nile TransferContract " +
	"c78af5a363df94d303c39e6e485b69912505f54cb89e1e5e060a408f700a7187 returned by " +
	"wallet/gettransactionbyid."

const viewVectorNote = "Nested TronTransactionView for the native Nile transfer: family, network, " +
	"expiration_unix_ms, ref_block_bytes, ref_block_hash, timestamp_unix_ms, action {kind,to,amount,fee_limit}. The view representation changes " +
	"intentionally; native canonical payload, raw_data bytes and digest remain unchanged. " +
	"Amounts and fee limits are decimal strings in sun."

// addressVectorCases are the three recorded cases: name and scalar literals,
// public key derived from the scalar with dcrd (the implementation
// secp256k1 is built on), address derived with the family's own
// DeriveAddress. Any mismatch with the committed file is exactly what the
// byte-for-byte check exists to surface.
func addressVectorCases() []struct {
	name              string
	privateKeyDecimal uint64
} {
	return []struct {
		name              string
		privateKeyDecimal uint64
	}{
		{"generator point G (private key 1)", 1},
		{"private key 2", 2},
		{"private key 4", 4},
	}
}

// addressVectorFile mirrors tron_address.json's shape; the field order is
// the wire order.
type addressVectorFile struct {
	Note  string             `json:"note"`
	Cases []addressVectorRow `json:"cases"`
}

type addressVectorRow struct {
	Name              string `json:"name"`
	PrivateKeyDecimal string `json:"private_key_decimal"`
	PublicKeyHex      string `json:"public_key_hex"`
	Address           string `json:"address"`
}

func buildAddressVector() ([]byte, error) {
	file := addressVectorFile{Note: addressVectorNote}

	for _, tc := range addressVectorCases() {
		scalar := new(big.Int).SetUint64(tc.privateKeyDecimal)

		raw := make([]byte, decredsecp.PrivKeyBytesLen)
		scalar.FillBytes(raw)

		pub := decredsecp.PrivKeyFromBytes(raw).PubKey().SerializeUncompressed()

		acc, err := chain.NewAccount(protocol.AddressFormatTron, pub)
		if err != nil {
			return nil, fmt.Errorf("building the account for private key %d: %w", tc.privateKeyDecimal, err)
		}

		addr, err := tron.DeriveAddress(acc)
		if err != nil {
			return nil, fmt.Errorf("deriving the address for private key %d: %w", tc.privateKeyDecimal, err)
		}

		file.Cases = append(file.Cases, addressVectorRow{
			Name:              tc.name,
			PrivateKeyDecimal: scalar.String(),
			PublicKeyHex:      hex.EncodeToString(pub),
			Address:           addr,
		})
	}

	return marshalVectorJSON(file)
}

// rawDataVectorFile mirrors tron_raw_data.json's shape.
type rawDataVectorFile struct {
	Note             string `json:"note"`
	RawDataHex       string `json:"raw_data_hex"`
	TxID             string `json:"txid"`
	RefBlockBytesHex string `json:"ref_block_bytes"`
	RefBlockHashHex  string `json:"ref_block_hash"`
	TimestampUnixMs  int64  `json:"timestamp"`
	ExpirationUnixMs int64  `json:"expiration"`
	OwnerAddressHex  string `json:"owner_address"`
	ToAddressHex     string `json:"to_address"`
	Amount           uint64 `json:"amount"`
}

// buildRawDataVector rebuilds the recorded Nile transaction from the raw
// field literals through the package's own builder, and hashes it: the
// raw_data_hex and txid the file records are the outputs, the rest are the
// inputs. The bytes came from a Nile node; regenerating
// them from buildRaw is what pins the builder to the network's own
// encoding.
func buildRawDataVector() ([]byte, error) {
	owner, err := hex.DecodeString("4176ec3ac28f2a9f485251dba865ff01c81748c2d2")
	if err != nil {
		return nil, fmt.Errorf("decoding owner_address: %w", err)
	}

	to, err := hex.DecodeString("412ae4afab0e243534eb38a941f5385145ea3a6964")
	if err != nil {
		return nil, fmt.Errorf("decoding to_address: %w", err)
	}

	refBlockBytes, err := hex.DecodeString("df92")
	if err != nil {
		return nil, fmt.Errorf("decoding ref_block_bytes: %w", err)
	}

	refBlockHash, err := hex.DecodeString("9f8fe8390967f1e7")
	if err != nil {
		return nil, fmt.Errorf("decoding ref_block_hash: %w", err)
	}

	raw, err := tron.BuildRawForTest(owner, to, tron.TxIntent{
		To:               "unused: buildRaw receives decoded recipient bytes",
		Amount:           189,
		RefBlockBytes:    refBlockBytes,
		RefBlockHash:     refBlockHash,
		TimestampUnixMs:  1788635338323,
		ExpirationUnixMs: 1788635397000,
	})
	if err != nil {
		return nil, fmt.Errorf("building raw_data: %w", err)
	}

	encoded, err := (proto.MarshalOptions{
		NoUnkeyedLiterals: struct{}{},
		AllowPartial:      false,
		Deterministic:     true,
		UseCachedSize:     false,
	}).Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("marshalling raw_data: %w", err)
	}

	file := rawDataVectorFile{
		Note:             rawDataVectorNote,
		RawDataHex:       hex.EncodeToString(encoded),
		TxID:             hex.EncodeToString(sha256Bytes(encoded)),
		RefBlockBytesHex: "df92",
		RefBlockHashHex:  "9f8fe8390967f1e7",
		TimestampUnixMs:  1788635338323,
		ExpirationUnixMs: 1788635397000,
		OwnerAddressHex:  "4176ec3ac28f2a9f485251dba865ff01c81748c2d2",
		ToAddressHex:     "412ae4afab0e243534eb38a941f5385145ea3a6964",
		Amount:           189,
	}

	return marshalVectorJSON(file)
}

// buildViewVector renders view.json in its committed hand-shaped form: the
// tx and body blocks are both conventional indented JSON. The body block is
// View's own output, decoded and re-marshalled through the same
// mustMarshalVector path as tx -- not a restated literal -- so a relabelled
// or reordered field reaches the diff. The bytes accumulate by append, the
// root generator's own way of writing hand-shaped files.
func buildViewVector(t *testing.T) ([]byte, error) {
	t.Helper()

	const (
		demoTo         = "TYNYPqVYqj7Fv8CqV3AJZ4mmhNuAx7CxHe"
		demoAmount     = uint64(1_000_000)
		demoRefBytes   = "1234"
		demoRefHash    = "0102030405060708"
		demoTimestamp  = int64(1757300000000)
		demoExpiration = int64(1757303600000)
	)

	refBlockBytes, err := hex.DecodeString(demoRefBytes)
	if err != nil {
		return nil, fmt.Errorf("decoding ref_block_bytes: %w", err)
	}

	refBlockHash, err := hex.DecodeString(demoRefHash)
	if err != nil {
		return nil, fmt.Errorf("decoding ref_block_hash: %w", err)
	}

	payload, err := tron.EncodeIntent(tron.TxIntent{
		To:               demoTo,
		Amount:           demoAmount,
		RefBlockBytes:    refBlockBytes,
		RefBlockHash:     refBlockHash,
		TimestampUnixMs:  demoTimestamp,
		ExpirationUnixMs: demoExpiration,
	})
	if err != nil {
		return nil, fmt.Errorf("encoding the demo intent: %w", err)
	}

	view, err := (tron.Family{}).View(demoAccount(t), wireIntent(payload))
	if err != nil {
		return nil, fmt.Errorf("viewing the demo intent: %w", err)
	}

	var body viewBody

	err = json.Unmarshal(view.Body, &body)
	if err != nil {
		return nil, fmt.Errorf("decoding View's body: %w", err)
	}

	tx := txVector{
		To:               demoTo,
		Amount:           demoAmount,
		RefBlockBytesHex: demoRefBytes,
		RefBlockHashHex:  demoRefHash,
		TimestampUnixMs:  demoTimestamp,
		ExpirationUnixMs: demoExpiration,
	}

	out := make([]byte, 0, 1024)

	out = append(out, "{\n"...)
	out = append(out, ("  \"note\": " + jsonQuote(viewVectorNote) + ",\n")...)
	out = append(out, ("  \"tx\": " + indentBlock(t, mustMarshalVector(tx), "  ") + ",\n")...)
	out = append(out, ("  \"chain_gid\": " + jsonQuote(demoChainGID) + ",\n")...)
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

// sha256Bytes is buildRawDataVector's digest step, named so the call site
// reads as what it is.
func sha256Bytes(b []byte) []byte {
	sum := sha256.Sum256(b)

	return sum[:]
}
