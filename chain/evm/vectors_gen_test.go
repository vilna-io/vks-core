package evm_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/holiman/uint256"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/evm"
)

// Regenerate vectors from constructors and fixed inputs, never by hand.
// Normal test runs compare bytes; -update writes changed fixtures.

// The -update flag is the package-level option the vector rule names; a
// flag var is the idiom flag.Bool requires.
//
//nolint:gochecknoglobals // package-level flag option, the idiom flag.Bool requires
var updateVectors = flag.Bool("update", false,
	"rewrite testdata/vectors/*.json from the family's constructors")

// TestVectorFilesRegenerateByteForByte rebuilds every file under
// testdata/vectors/ (evm_address.json, evm_signing_hash.json, view.json,
// view_delegation.json, erc20_calldata.json, authorization.json,
// handleops.json, view_sponsored.json, envelope_calldata.json,
// view_envelope.json and view_sponsor_delegation.json) from the same
// constructors the package's own reproduction tests drive, and refuses
// anything but a byte-for-byte match with the committed files.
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

// buildVectorFiles runs the producers. Each builds its file from the
// package's public constructors (EncodeIntent, Prepare's independent
// go-ethereum road, DeriveAddress, View, the ERC-20 calldata builders,
// AuthorizationTuple) over the demo fixtures the reproduction tests use --
// demoIntent here is the same function prepare_test.go pins its vector
// against.
//
// Each review case has its own {note, tx, body} file, keeping its encoded
// transaction and displayed body independently reproducible.
func buildVectorFiles(t *testing.T) ([]vectorFile, error) {
	t.Helper()

	address, err := buildAddressVector()
	if err != nil {
		return nil, fmt.Errorf("evm_address.json: %w", err)
	}

	signing, err := buildSigningHashVector(t)
	if err != nil {
		return nil, fmt.Errorf("evm_signing_hash.json: %w", err)
	}

	view, err := buildViewVector(t)
	if err != nil {
		return nil, fmt.Errorf("view.json: %w", err)
	}

	viewDelegation, err := buildViewDelegationVector(t)
	if err != nil {
		return nil, fmt.Errorf("view_delegation.json: %w", err)
	}

	erc20Calldata, err := buildERC20CalldataVector()
	if err != nil {
		return nil, fmt.Errorf("erc20_calldata.json: %w", err)
	}

	authorization, err := buildAuthorizationVector()
	if err != nil {
		return nil, fmt.Errorf("authorization.json: %w", err)
	}

	handleOps, err := buildHandleOpsVector()
	if err != nil {
		return nil, fmt.Errorf("handleops.json: %w", err)
	}

	viewSponsored, err := buildViewSponsoredVector(t)
	if err != nil {
		return nil, fmt.Errorf("view_sponsored.json: %w", err)
	}

	envelopeCalldata, err := buildEnvelopeCalldataVector()
	if err != nil {
		return nil, fmt.Errorf("envelope_calldata.json: %w", err)
	}

	viewEnvelope, err := buildViewEnvelopeVector(t)
	if err != nil {
		return nil, fmt.Errorf("view_envelope.json: %w", err)
	}

	viewSponsorDelegation, err := buildViewSponsorDelegationVector(t)
	if err != nil {
		return nil, fmt.Errorf("view_sponsor_delegation.json: %w", err)
	}

	return []vectorFile{
		{name: "evm_address.json", content: address},
		{name: "evm_signing_hash.json", content: signing},
		{name: "view.json", content: view},
		{name: "view_delegation.json", content: viewDelegation},
		{name: "erc20_calldata.json", content: erc20Calldata},
		{name: "authorization.json", content: authorization},
		{name: "handleops.json", content: handleOps},
		{name: "view_sponsored.json", content: viewSponsored},
		{name: "envelope_calldata.json", content: envelopeCalldata},
		{name: "view_envelope.json", content: viewEnvelope},
		{name: "view_sponsor_delegation.json", content: viewSponsorDelegation},
	}, nil
}

// The generator owns vector descriptions as well as their encoded data.

const addressVectorNote = "Public test vectors for SEC1 public keys and EIP-55 addresses. " +
	"private_key_decimal records the deterministic test scalar; these keys must not hold funds. " +
	"Tests decode public_key_hex directly. The digits-only case checks an address whose " +
	"checksum does not change its spelling."

const signingHashVectorNote = "Canonical intent and EIP-1559 signing hash for a self-paid " +
	"0.005 ETH transfer on Sepolia. payload_hex uses this package's canonical codec. " +
	"The digest can be checked using go-ethereum's DynamicFeeTx and LatestSignerForChainID."

const viewVectorNote = "ERC-20 transfer review with self payment. The built transaction " +
	"targets the token contract with zero native value and an empty authorization list. " +
	"Fees are in wei; token amounts are in the token's smallest unit."

const viewDelegationVectorNote = "Revocation review: payment and built are null because " +
	"a sponsor's envelope carries the signed authorization. The event contains only the " +
	"account nonce; the delegate is implicitly the zero address."

const erc20CalldataVectorNote = "ERC-20 ABI-encoded call vectors for chain/evm.ERC20TransferCalldata " +
	"and chain/evm.ERC20ApproveCalldata: the four-byte selector " +
	"(keccak256(\"transfer(address,uint256)\") = a9059cbb, " +
	"keccak256(\"approve(address,uint256)\") = 095ea7b3) followed by two 32-byte words, the " +
	"address and the amount, both left-padded -- 68 bytes. The recipient/spender is the " +
	"same demo address view.json's erc20_transfer case pays; the transfer case's amount is " +
	"ten USDC (10_000_000, 6 decimals), the approve case's five (5_000_000) -- two different " +
	"amounts so the vector cannot pass by accidentally reusing one word for the other."

// addressVectorFile mirrors evm_address.json's shape; the field order is the
// wire order.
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

// addressVectorCases are the four recorded cases: name and scalar literals,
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
		{"mixed case in the address's first characters", 4},
		{"digits-only address -- checksum leaves it unchanged", 3375153},
	}
}

func buildAddressVector() ([]byte, error) {
	file := addressVectorFile{Note: addressVectorNote}

	for _, tc := range addressVectorCases() {
		scalar := new(big.Int).SetUint64(tc.privateKeyDecimal)

		raw := make([]byte, secp256k1.PrivKeyBytesLen)
		scalar.FillBytes(raw)

		pub := secp256k1.PrivKeyFromBytes(raw).PubKey().SerializeUncompressed()

		acc, err := chain.NewAccount(protocol.AddressFormatEVM, pub)
		if err != nil {
			return nil, fmt.Errorf("building the account for private key %d: %w", tc.privateKeyDecimal, err)
		}

		addr, err := evm.DeriveAddress(acc)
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

// signingHashVectorFile mirrors evm_signing_hash.json's shape.
type signingHashVectorFile struct {
	Note  string                 `json:"note"`
	Cases []signingHashVectorRow `json:"cases"`
}

type signingHashVectorRow struct {
	Name        string `json:"name"`
	PayloadHex  string `json:"payload_hex"`
	SigningHash string `json:"signing_hash"`
}

func buildSigningHashVector(t *testing.T) ([]byte, error) {
	t.Helper()

	intent := demoIntent()

	payload, err := evm.EncodeIntent(intent)
	if err != nil {
		return nil, fmt.Errorf("encoding the demo intent: %w", err)
	}

	digest := goEthereumSigningHash(t, intent)

	file := signingHashVectorFile{
		Note: signingHashVectorNote,
		Cases: []signingHashVectorRow{
			{
				Name:        "demo intent (Sepolia, generator-point-G recipient)",
				PayloadHex:  hex.EncodeToString(payload),
				SigningHash: hex.EncodeToString(digest[:]),
			},
		},
	}

	return marshalVectorJSON(file)
}

// viewDemoIntent is view.json's fixed erc20_transfer/self case: the same
// values view_test.go's TestViewRendersTheVectorsRecordedBody reads back out
// of the committed file, restated here as the literal inputs the generator
// builds from -- Go's own type, not JSON, is this generator's source of
// truth for what it writes.
func viewDemoIntent() evm.TxIntent {
	return evm.TxIntent{
		ChainID: 11155111,
		Action:  evm.ActionERC20Transfer,
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce:                7,
			GasLimit:             60000,
			MaxFeePerGas:         "30000000000",
			MaxPriorityFeePerGas: "1000000000",
		}},
		Token:  demoTokenAddress,
		To:     erc20RecipientAddress,
		Amount: "10000000", // 10 USDC, 6 decimals
	}
}

// buildViewVector renders view.json in its committed hand-shaped form: the
// tx block is conventional indented JSON, restating viewDemoIntent's own
// fields; the body block is View's own output, decoded and re-marshalled
// through the same mustMarshalVector path as tx -- not a restated literal
// -- so a relabelled or reordered field reaches the diff. The bytes
// accumulate by append, the root generator's own way of writing
// hand-shaped files.
func buildViewVector(t *testing.T) ([]byte, error) {
	t.Helper()

	demo := viewDemoIntent()

	payload, err := evm.EncodeIntent(demo)
	if err != nil {
		return nil, fmt.Errorf("encoding the demo intent: %w", err)
	}

	view, err := (evm.Family{}).View(demoAccount(t), chain.Intent{
		ChainGID: viewChainGID,
		Kind:     evm.ActionERC20Transfer.Kind(),
		Payload:  payload,
	})
	if err != nil {
		return nil, fmt.Errorf("viewing the demo intent: %w", err)
	}

	var body viewBody

	err = json.Unmarshal(view.Body, &body)
	if err != nil {
		return nil, fmt.Errorf("decoding View's body: %w", err)
	}

	tx := viewTxVector{
		ChainID:              strconv.FormatUint(demo.ChainID, 10),
		Token:                demo.Token,
		To:                   demo.To,
		Amount:               demo.Amount,
		Nonce:                strconv.FormatUint(demo.Payment.Self.Nonce, 10),
		GasLimit:             strconv.FormatUint(demo.Payment.Self.GasLimit, 10),
		MaxFeePerGas:         demo.Payment.Self.MaxFeePerGas,
		MaxPriorityFeePerGas: demo.Payment.Self.MaxPriorityFeePerGas,
	}

	out := make([]byte, 0, 1536)

	out = append(out, "{\n"...)
	out = append(out, ("  \"note\": " + jsonQuote(viewVectorNote) + ",\n")...)
	out = append(out, ("  \"tx\": " + indentBlock(t, mustMarshalVector(tx)) + ",\n")...)
	out = append(out, ("  \"body\": " + indentBlock(t, mustMarshalVector(body)) + "\n")...)
	out = append(out, "}\n"...)

	return out, nil
}

// erc20RecipientAddress is the recipient/spender both erc20_calldata.json's
// cases and view.json's erc20_transfer case pay -- the same demo address
// used in the ERC20TransferCalldata reference example.
const erc20RecipientAddress = "0x8B9EfAA487bAf75a37588fa9A1603c10aF5508c2"

// erc20CalldataVectorFile mirrors erc20_calldata.json's shape.
type erc20CalldataVectorFile struct {
	Note  string                `json:"note"`
	Cases []erc20CalldataVector `json:"cases"`
}

type erc20CalldataVector struct {
	Name        string `json:"name"`
	Address     string `json:"address"`
	Amount      string `json:"amount"`
	CalldataHex string `json:"calldata_hex"`
}

// buildERC20CalldataVector renders erc20_calldata.json from
// ERC20TransferCalldata and ERC20ApproveCalldata directly -- neither
// function needs a chain.Family, an account or a chain id, so this
// generator calls them with nothing but the two literal address/amount
// pairs the note describes.
func buildERC20CalldataVector() ([]byte, error) {
	transferAmount, ok := new(big.Int).SetString("10000000", 10)
	if !ok {
		return nil, errors.New("parsing the transfer vector's amount")
	}

	approveAmount, ok := new(big.Int).SetString("5000000", 10)
	if !ok {
		return nil, errors.New("parsing the approve vector's amount")
	}

	file := erc20CalldataVectorFile{
		Note: erc20CalldataVectorNote,
		Cases: []erc20CalldataVector{
			{
				Name:        "transfer(address,uint256): 10 USDC",
				Address:     erc20RecipientAddress,
				Amount:      "10000000",
				CalldataHex: hex.EncodeToString(evm.ERC20TransferCalldata(erc20RecipientAddress, transferAmount)),
			},
			{
				Name:        "approve(address,uint256): 5 USDC",
				Address:     erc20RecipientAddress,
				Amount:      "5000000",
				CalldataHex: hex.EncodeToString(evm.ERC20ApproveCalldata(erc20RecipientAddress, approveAmount)),
			},
		},
	}

	return marshalVectorJSON(file)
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

// indentBlockPad is the one indent every hand-shaped vector file in this
// generator nests a JSON value at -- two spaces, the same width
// marshalVectorJSON's own SetIndent uses, so a nested block reads as one
// more level of the same indentation, not a different one.
const indentBlockPad = "  "

// indentBlock indents every line of a marshalled JSON value by
// indentBlockPad, except the first -- the opening brace sits on the key's
// own line -- and returns it without its trailing newline, ready to sit
// inside a parent object as the value of one key.
func indentBlock(t *testing.T, block []byte) string {
	t.Helper()

	lines := strings.Split(strings.TrimSuffix(string(block), "\n"), "\n")

	for i, line := range lines {
		if i > 0 && line != "" {
			lines[i] = indentBlockPad + line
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

// viewDelegationDemoIntent is view_delegation.json's fixed delegation case:
// the same values a dedicated view test reads back out of the committed
// file, restated here as the literal inputs the generator builds from.
func viewDelegationDemoIntent() evm.TxIntent {
	return evm.TxIntent{
		ChainID:      11155111,
		Action:       evm.ActionDelegation,
		AccountNonce: 2,
	}
}

// buildViewDelegationVector records the revocation intent and actual View output
// in the same {note, tx, body} shape as the other review vectors.
func buildViewDelegationVector(t *testing.T) ([]byte, error) {
	t.Helper()

	demo := viewDelegationDemoIntent()

	payload, err := evm.EncodeIntent(demo)
	if err != nil {
		return nil, fmt.Errorf("encoding the delegation demo intent: %w", err)
	}

	view, err := (evm.Family{}).View(demoAccount(t), chain.Intent{
		ChainGID: viewChainGID,
		Kind:     evm.ActionDelegation.Kind(),
		Payload:  payload,
	})
	if err != nil {
		return nil, fmt.Errorf("viewing the delegation demo intent: %w", err)
	}

	var body viewDelegationBody

	err = json.Unmarshal(view.Body, &body)
	if err != nil {
		return nil, fmt.Errorf("decoding View's body: %w", err)
	}

	tx := viewDelegationTxVector{
		ChainID:      strconv.FormatUint(demo.ChainID, 10),
		AccountNonce: strconv.FormatUint(demo.AccountNonce, 10),
	}

	out := make([]byte, 0, 768)

	out = append(out, "{\n"...)
	out = append(out, ("  \"note\": " + jsonQuote(viewDelegationVectorNote) + ",\n")...)
	out = append(out, ("  \"tx\": " + indentBlock(t, mustMarshalVector(tx)) + ",\n")...)
	out = append(out, ("  \"body\": " + indentBlock(t, mustMarshalVector(body)) + "\n")...)
	out = append(out, "}\n"...)

	return out, nil
}

const authorizationVectorNote = "EIP-7702 authorization from Sepolia transaction " +
	"0x7b793f20ae4680930091cf5e4c89a8aac8a282af55d5759fd66e7065cafb516b, block 11671164, " +
	"installing the Dfns delegate. sig_hash and authority are computed through go-ethereum. " +
	"r, s and sig_hash are unprefixed hex; delegate and authority use EIP-55 addresses."

// authorizationVectorFile mirrors testdata/vectors/authorization.json's
// shape.
type authorizationVectorFile struct {
	Note      string `json:"note"`
	ChainID   string `json:"chain_id"`
	Delegate  string `json:"delegate"`
	Nonce     string `json:"nonce"`
	YParity   uint8  `json:"y_parity"`
	R         string `json:"r"`
	S         string `json:"s"`
	SigHash   string `json:"sig_hash"`
	Authority string `json:"authority"`
}

// buildAuthorizationVector recomputes the signing hash and authority from the
// recorded transaction fields rather than copying expected results.
func buildAuthorizationVector() ([]byte, error) {
	rBytes, err := hex.DecodeString(appendixAR)
	if err != nil {
		return nil, fmt.Errorf("decoding the vector's r: %w", err)
	}

	sBytes, err := hex.DecodeString(appendixAS)
	if err != nil {
		return nil, fmt.Errorf("decoding the vector's s: %w", err)
	}

	tuple := evm.AuthorizationTuple{
		ChainID:  appendixAChainID,
		Delegate: appendixADelegate,
		Nonce:    appendixANonce,
		YParity:  appendixAYParity,
		R:        [32]byte(rBytes),
		S:        [32]byte(sBytes),
	}

	sigHash := tuple.SigHash()

	authority, err := tuple.Authority()
	if err != nil {
		return nil, fmt.Errorf("recovering the vector's authority: %w", err)
	}

	file := authorizationVectorFile{
		Note:      authorizationVectorNote,
		ChainID:   strconv.FormatUint(tuple.ChainID, 10),
		Delegate:  tuple.Delegate,
		Nonce:     strconv.FormatUint(tuple.Nonce, 10),
		YParity:   tuple.YParity,
		R:         appendixAR,
		S:         appendixAS,
		SigHash:   hex.EncodeToString(sigHash[:]),
		Authority: authority,
	}

	return marshalVectorJSON(file)
}

const handleOpsVectorNote = "HandleOps digest and calldata for the reference transaction " +
	"recorded in authorization.json. The EIP-712 verifyingContract is the sponsored account, " +
	"not the delegate. The compact signature uses EIP-2098; delegate_nonce is a storage nonce, " +
	"not an EVM account nonce. The ERC-20 example reuses erc20_calldata.json."

// handleOpsVectorFileOut mirrors testdata/vectors/handleops.json's shape --
// the generator's own writer-side type, kept separate from
// handleops_test.go's reader-side handleOpsVectorFile the same way every
// other vector file in this package splits the two.
type handleOpsVectorFileOut struct {
	Note            string `json:"note"`
	ChainID         string `json:"chain_id"`
	Account         string `json:"account"`
	Sponsor         string `json:"sponsor"`
	DelegateNonce   string `json:"delegate_nonce"`
	UserOpsHex      string `json:"user_ops_hex"`
	DomainHash      string `json:"domain_hash"`
	StructHash      string `json:"struct_hash"`
	Digest          string `json:"digest"`
	R               string `json:"r"`
	VS              string `json:"vs"`
	RecoveredSender string `json:"recovered_sender"`
	CalldataHex     string `json:"calldata_hex"`
	USDCUserOpsHex  string `json:"usdc_user_ops_hex"`
}

// buildHandleOpsVector recomputes digest and calldata from the reference
// transaction fields using HandleOpsDigest and HandleOpsCalldata.
// usdc_user_ops_hex is built the same way, from the package's own
// ERC20TransferCalldata and PackUserOp over the same ten-USDC values
// erc20_calldata.json's transfer case already pins.
func buildHandleOpsVector() ([]byte, error) {
	userOps, err := hex.DecodeString(appendixAUserOps)
	if err != nil {
		return nil, fmt.Errorf("decoding the vector's user_ops: %w", err)
	}

	rBytes, err := hex.DecodeString(appendixAActionR)
	if err != nil {
		return nil, fmt.Errorf("decoding the vector's r: %w", err)
	}

	vsBytes, err := hex.DecodeString(appendixAActionVS)
	if err != nil {
		return nil, fmt.Errorf("decoding the vector's vs: %w", err)
	}

	digest := evm.HandleOpsDigest(appendixAChainID, appendixASender, userOps, appendixADelegateNonce, appendixASponsor)
	calldata := evm.HandleOpsCalldata(userOps, [32]byte(rBytes), [32]byte(vsBytes))

	transferAmount, ok := new(big.Int).SetString("10000000", 10)
	if !ok {
		return nil, errors.New("parsing the USDC example's amount")
	}

	usdcData := evm.ERC20TransferCalldata(erc20RecipientAddress, transferAmount)
	usdcUserOps := evm.PackUserOp(demoTokenAddress, big.NewInt(0), usdcData)

	file := handleOpsVectorFileOut{
		Note:            handleOpsVectorNote,
		ChainID:         strconv.FormatUint(appendixAChainID, 10),
		Account:         appendixASender,
		Sponsor:         appendixASponsor,
		DelegateNonce:   strconv.FormatUint(appendixADelegateNonce, 10),
		UserOpsHex:      hex.EncodeToString(userOps),
		DomainHash:      appendixADomainHash,
		StructHash:      appendixAStructHash,
		Digest:          hex.EncodeToString(digest[:]),
		R:               appendixAActionR,
		VS:              appendixAActionVS,
		RecoveredSender: appendixASender,
		CalldataHex:     hex.EncodeToString(calldata),
		USDCUserOpsHex:  hex.EncodeToString(usdcUserOps),
	}

	return marshalVectorJSON(file)
}

const viewSponsoredVectorNote = "Sponsored transfer review using the deterministic demo " +
	"account, not the reference transaction's account. The installation authorization is " +
	"the first digest and the action is second. built is null because assembly produces " +
	"an ingredient rather than a broadcast-ready transaction."

// viewSponsoredDemoIntent combines the reference transaction fields with a
// fresh authorization hint for the deterministic demo account.
func viewSponsoredDemoIntent() evm.TxIntent {
	return evm.TxIntent{
		ChainID: 11155111,
		Action:  evm.ActionTransfer,
		Payment: evm.Payment{Sponsored: &evm.SponsoredPayment{
			Sponsor:       appendixASponsor,
			DelegateNonce: 0,
			Authorization: &evm.Authorization{
				Delegate:     appendixADelegate,
				AccountNonce: appendixANonce,
			},
		}},
		To:    erc20RecipientAddress,
		Value: "1000000000000000", // 0.001 ETH
	}
}

// buildViewSponsoredVector renders view_sponsored.json: the same
// hand-shaped {note, tx, body} object buildViewVector and
// buildViewDelegationVector build, body decoded from View's own output and
// re-marshalled through mustMarshalVector rather than a restated literal,
// so a relabelled or reordered field reaches the diff.
func buildViewSponsoredVector(t *testing.T) ([]byte, error) {
	t.Helper()

	demo := viewSponsoredDemoIntent()

	payload, err := evm.EncodeIntent(demo)
	if err != nil {
		return nil, fmt.Errorf("encoding the sponsored demo intent: %w", err)
	}

	view, err := (evm.Family{}).View(demoAccount(t), chain.Intent{
		ChainGID: viewChainGID,
		Kind:     evm.ActionTransfer.Kind(),
		Payload:  payload,
	})
	if err != nil {
		return nil, fmt.Errorf("viewing the sponsored demo intent: %w", err)
	}

	var body viewSponsoredBody

	err = json.Unmarshal(view.Body, &body)
	if err != nil {
		return nil, fmt.Errorf("decoding View's body: %w", err)
	}

	tx := viewSponsoredTxVector{
		ChainID:       strconv.FormatUint(demo.ChainID, 10),
		To:            demo.To,
		Value:         demo.Value,
		Sponsor:       demo.Payment.Sponsored.Sponsor,
		DelegateNonce: strconv.FormatUint(demo.Payment.Sponsored.DelegateNonce, 10),
		Authorization: viewSponsoredAuthorizationHintVector{
			Delegate:     demo.Payment.Sponsored.Authorization.Delegate,
			AccountNonce: strconv.FormatUint(demo.Payment.Sponsored.Authorization.AccountNonce, 10),
		},
	}

	out := make([]byte, 0, 1536)

	out = append(out, "{\n"...)
	out = append(out, ("  \"note\": " + jsonQuote(viewSponsoredVectorNote) + ",\n")...)
	out = append(out, ("  \"tx\": " + indentBlock(t, mustMarshalVector(tx)) + ",\n")...)
	out = append(out, ("  \"body\": " + indentBlock(t, mustMarshalVector(body)) + "\n")...)
	out = append(out, "}\n"...)

	return out, nil
}

const envelopeCalldataVectorNote = "EIP-7702 envelope for the reference transaction in " +
	"authorization.json. The sponsor pays gas; the target is the sponsored account. " +
	"Calldata comes from HandleOpsCalldata and the signing hash from go-ethereum's SetCodeTx, " +
	"independently of this package's envelope builder."

// envelopeCalldataVectorFileOut mirrors testdata/vectors/envelope_calldata.json's
// shape -- this file's own generator-side type, kept separate from
// envelope_test.go's own reader-side envelopeCalldataVectorFile the same
// way every other vector file in this package splits the two.
type envelopeCalldataVectorFileOut struct {
	Note                 string                           `json:"note"`
	ChainID              string                           `json:"chain_id"`
	To                   string                           `json:"to"`
	Nonce                string                           `json:"nonce"`
	GasLimit             string                           `json:"gas_limit"`
	MaxFeePerGas         string                           `json:"max_fee_per_gas"`
	MaxPriorityFeePerGas string                           `json:"max_priority_fee_per_gas"`
	InputHex             string                           `json:"input_hex"`
	Authorization        envelopeCalldataAuthVectorRowOut `json:"authorization"`
	SigningHash          string                           `json:"signing_hash"`
}

type envelopeCalldataAuthVectorRowOut struct {
	ChainID  string `json:"chain_id"`
	Delegate string `json:"delegate"`
	Nonce    string `json:"nonce"`
	YParity  uint8  `json:"y_parity"`
	R        string `json:"r"`
	S        string `json:"s"`
}

// buildEnvelopeCalldataVector combines HandleOpsCalldata with go-ethereum's
// SetCodeTx hash, independently of the production envelope transaction builder.
func buildEnvelopeCalldataVector() ([]byte, error) {
	userOps, err := hex.DecodeString(appendixAUserOps)
	if err != nil {
		return nil, fmt.Errorf("decoding the vector's user_ops: %w", err)
	}

	actionR, err := hex.DecodeString(appendixAActionR)
	if err != nil {
		return nil, fmt.Errorf("decoding the vector's action r: %w", err)
	}

	actionVS, err := hex.DecodeString(appendixAActionVS)
	if err != nil {
		return nil, fmt.Errorf("decoding the vector's action vs: %w", err)
	}

	calldata := evm.HandleOpsCalldata(userOps, [32]byte(actionR), [32]byte(actionVS))

	authR, err := hex.DecodeString(appendixAR)
	if err != nil {
		return nil, fmt.Errorf("decoding the vector's authorization r: %w", err)
	}

	authS, err := hex.DecodeString(appendixAS)
	if err != nil {
		return nil, fmt.Errorf("decoding the vector's authorization s: %w", err)
	}

	const (
		envelopeNonce                = 0
		envelopeGasLimitVector       = 134816
		envelopeMaxFeePerGasVector   = "2303209824"
		envelopeMaxPriorityFeeVector = "50000000"
	)

	feeCap, ok := new(big.Int).SetString(envelopeMaxFeePerGasVector, 10)
	if !ok {
		return nil, errors.New("parsing the vector's max_fee_per_gas")
	}

	tipCap, ok := new(big.Int).SetString(envelopeMaxPriorityFeeVector, 10)
	if !ok {
		return nil, errors.New("parsing the vector's max_priority_fee_per_gas")
	}

	tx := types.SetCodeTx{
		ChainID:   uint256.NewInt(appendixAChainID),
		Nonce:     envelopeNonce,
		GasTipCap: uint256.MustFromBig(tipCap),
		GasFeeCap: uint256.MustFromBig(feeCap),
		Gas:       envelopeGasLimitVector,
		To:        common.HexToAddress(appendixASender),
		Value:     uint256.NewInt(0),
		Data:      calldata,
		AuthList: []types.SetCodeAuthorization{{
			ChainID: *uint256.NewInt(appendixAChainID),
			Address: common.HexToAddress(appendixADelegate),
			Nonce:   appendixANonce,
			V:       appendixAYParity,
			R:       *uint256.MustFromBig(new(big.Int).SetBytes(authR)),
			S:       *uint256.MustFromBig(new(big.Int).SetBytes(authS)),
		}},
	}

	signer := types.LatestSignerForChainID(big.NewInt(appendixAChainID))
	hash := signer.Hash(types.NewTx(&tx))

	file := envelopeCalldataVectorFileOut{
		Note:                 envelopeCalldataVectorNote,
		ChainID:              strconv.FormatUint(appendixAChainID, 10),
		To:                   appendixASender,
		Nonce:                strconv.FormatUint(envelopeNonce, 10),
		GasLimit:             strconv.FormatUint(envelopeGasLimitVector, 10),
		MaxFeePerGas:         envelopeMaxFeePerGasVector,
		MaxPriorityFeePerGas: envelopeMaxPriorityFeeVector,
		InputHex:             hex.EncodeToString(calldata),
		Authorization: envelopeCalldataAuthVectorRowOut{
			ChainID:  strconv.FormatUint(appendixAChainID, 10),
			Delegate: appendixADelegate,
			Nonce:    strconv.FormatUint(appendixANonce, 10),
			YParity:  appendixAYParity, R: appendixAR, S: appendixAS,
		},
		SigningHash: hex.EncodeToString(hash[:]),
	}

	return marshalVectorJSON(file)
}

const viewEnvelopeVectorNote = "The sponsor_envelope view contains the funding target and authorization, " +
	"not a reconstructed inner business action. Synthetic fixture: sponsor key 1 and source key 2, " +
	"signed independently of Assemble. The original ingredient carries a native transfer and a " +
	"Sepolia installation authorization; built is a zero-value type-4 sponsor transaction."

// buildViewEnvelopeVector renders view_envelope.json: a hand-shaped {note,
// tx, body} object, tx recording the fixture's own gas fields and the raw
// ingredient bytes (ingredient_hex), body View's own output decoded and
// re-marshalled through mustMarshalVector rather than a restated literal,
// so a relabelled or reordered field reaches the diff.
func buildViewEnvelopeVector(t *testing.T) ([]byte, error) {
	t.Helper()

	_, toAddr, ingredient := wellFormedEnvelopeParts(t)
	ingredientBytes := evm.EncodeIngredient(ingredient)

	demo := evm.TxIntent{
		ChainID: appendixAChainID,
		Action:  evm.ActionSponsorEnvelope,
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce: 0, GasLimit: envelopeGasLimit,
			MaxFeePerGas: envelopeMaxFeePerGas, MaxPriorityFeePerGas: envelopeMaxPriorityFeePerGas,
		}},
		To:         toAddr,
		Ingredient: ingredientBytes,
	}

	payload, err := evm.EncodeIntent(demo)
	if err != nil {
		return nil, fmt.Errorf("encoding the envelope demo intent: %w", err)
	}

	view, err := (evm.Family{}).View(demoAccount(t), chain.Intent{
		ChainGID: viewChainGID,
		Kind:     evm.ActionSponsorEnvelope.Kind(),
		Payload:  payload,
	})
	if err != nil {
		return nil, fmt.Errorf("viewing the envelope demo intent: %w", err)
	}

	var body viewEnvelopeBody

	err = json.Unmarshal(view.Body, &body)
	if err != nil {
		return nil, fmt.Errorf("decoding View's body: %w", err)
	}

	tx := viewEnvelopeTxVector{
		ChainID:      strconv.FormatUint(demo.ChainID, 10),
		To:           demo.To,
		Nonce:        strconv.FormatUint(demo.Payment.Self.Nonce, 10),
		GasLimit:     strconv.FormatUint(demo.Payment.Self.GasLimit, 10),
		MaxFeePerGas: demo.Payment.Self.MaxFeePerGas, MaxPriorityFeePerGas: demo.Payment.Self.MaxPriorityFeePerGas,
		IngredientHex: hex.EncodeToString(ingredientBytes),
	}

	out := make([]byte, 0, 2560)

	out = append(out, "{\n"...)
	out = append(out, ("  \"note\": " + jsonQuote(viewEnvelopeVectorNote) + ",\n")...)
	out = append(out, ("  \"tx\": " + indentBlock(t, mustMarshalVector(tx)) + ",\n")...)
	out = append(out, ("  \"body\": " + indentBlock(t, mustMarshalVector(body)) + "\n")...)
	out = append(out, "}\n"...)

	return out, nil
}

const viewSponsorDelegationVectorNote = "Revocation-envelope review using the same public " +
	"test account as view_envelope.json (private key 2). The authorization names the zero " +
	"delegate; no action signature is present. The built transaction is type 4."

// buildViewSponsorDelegationVector renders view_sponsor_delegation.json,
// the same hand-shaped {note, tx, body} object buildViewEnvelopeVector
// builds.
func buildViewSponsorDelegationVector(t *testing.T) ([]byte, error) {
	t.Helper()

	toPriv := envelopeSponsoredPrivateKey(t)

	toAddr, err := evm.DeriveAddress(envelopeSponsoredAccount(t))
	if err != nil {
		return nil, fmt.Errorf("deriving the sponsored account's own address: %w", err)
	}

	tuple := signAuthorizationTuple(t, toPriv, appendixAChainID, zeroDelegateAddress, 2)
	ingredientBytes := evm.EncodeIngredient(evm.Ingredient{Authorization: &tuple})

	demo := evm.TxIntent{
		ChainID: appendixAChainID,
		Action:  evm.ActionSponsorDelegation,
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce: 1, GasLimit: envelopeGasLimit,
			MaxFeePerGas: envelopeMaxFeePerGas, MaxPriorityFeePerGas: envelopeMaxPriorityFeePerGas,
		}},
		To:         toAddr,
		Ingredient: ingredientBytes,
	}

	payload, err := evm.EncodeIntent(demo)
	if err != nil {
		return nil, fmt.Errorf("encoding the sponsor_delegation demo intent: %w", err)
	}

	view, err := (evm.Family{}).View(demoAccount(t), chain.Intent{
		ChainGID: viewChainGID,
		Kind:     evm.ActionSponsorDelegation.Kind(),
		Payload:  payload,
	})
	if err != nil {
		return nil, fmt.Errorf("viewing the sponsor_delegation demo intent: %w", err)
	}

	var body viewSponsorDelegationBody

	err = json.Unmarshal(view.Body, &body)
	if err != nil {
		return nil, fmt.Errorf("decoding View's body: %w", err)
	}

	tx := viewSponsorDelegationTxVector{
		ChainID:      strconv.FormatUint(demo.ChainID, 10),
		To:           demo.To,
		Nonce:        strconv.FormatUint(demo.Payment.Self.Nonce, 10),
		GasLimit:     strconv.FormatUint(demo.Payment.Self.GasLimit, 10),
		MaxFeePerGas: demo.Payment.Self.MaxFeePerGas, MaxPriorityFeePerGas: demo.Payment.Self.MaxPriorityFeePerGas,
		IngredientHex: hex.EncodeToString(ingredientBytes),
	}

	out := make([]byte, 0, 2048)

	out = append(out, "{\n"...)
	out = append(out, ("  \"note\": " + jsonQuote(viewSponsorDelegationVectorNote) + ",\n")...)
	out = append(out, ("  \"tx\": " + indentBlock(t, mustMarshalVector(tx)) + ",\n")...)
	out = append(out, ("  \"body\": " + indentBlock(t, mustMarshalVector(body)) + "\n")...)
	out = append(out, "}\n"...)

	return out, nil
}
