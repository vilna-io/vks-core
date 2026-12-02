package bitcoin_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	btcaddress "github.com/btcsuite/btcd/address/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/bitcoin"
)

// addressVectorCase is one row of bitcoin_address.json.
type addressVectorCase struct {
	Name            string `json:"name"`
	Format          string `json:"format"`
	Address         string `json:"address"`
	ScriptPubKeyHex string `json:"script_pub_key_hex"`
}

type addressVectorFile struct {
	Note         string              `json:"note"`
	PublicKeyHex string              `json:"public_key_hex"`
	Cases        []addressVectorCase `json:"cases"`
}

// addressFormats maps the vectors' format names onto protocol formats. A
// function, not a package-level variable, so the test carries no shared
// state.
func addressFormats() map[string]protocol.AddressFormat {
	return map[string]protocol.AddressFormat{
		"p2wpkh":         protocol.AddressFormatP2WPKH,
		"p2sh":           protocol.AddressFormatP2SH,
		"p2wpkh-testnet": protocol.AddressFormatP2WPKHTestnet,
		"p2sh-testnet":   protocol.AddressFormatP2SHTestnet,
	}
}

func loadAddressVectors(t *testing.T) addressVectorFile {
	t.Helper()

	raw, err := os.ReadFile("testdata/vectors/bitcoin_address.json")
	require.NoError(t, err)

	var f addressVectorFile
	require.NoError(t, json.Unmarshal(raw, &f))
	require.Len(t, f.Cases, 4)

	return f
}

func TestDeriveAddressMatchesVectors(t *testing.T) {
	t.Parallel()

	vectors := loadAddressVectors(t)

	for _, tc := range vectors.Cases {
		format, ok := addressFormats()[tc.Format]
		require.True(t, ok, "unknown format in vectors: %q", tc.Format)

		addr, err := bitcoin.DeriveAddress(gAccount(t, format))
		require.NoError(t, err, tc.Name)
		require.Equal(t, tc.Address, addr, tc.Name)
	}
}

func TestScriptPubKeyOfMatchesVectors(t *testing.T) {
	t.Parallel()

	vectors := loadAddressVectors(t)

	for _, tc := range vectors.Cases {
		format, ok := addressFormats()[tc.Format]
		require.True(t, ok, "unknown format in vectors: %q", tc.Format)

		script, err := bitcoin.ScriptPubKeyOf(gAccount(t, format))
		require.NoError(t, err, tc.Name)
		require.Equal(t, tc.ScriptPubKeyHex, hex.EncodeToString(script), tc.Name)
	}
}

// TestDeriveAddressRefusesP2TR pins the served-format gate at the format
// the seam's own vocabulary derives a suite for but this family does not
// serve: P2TR signs under the Schnorr suite, so a well-formed P2TR account
// is a valid account and still no SegWit derivation. The refusal must come
// from the family's gate -- a check that answered on suite agreement alone
// would happily derive one.
func TestDeriveAddressRefusesP2TR(t *testing.T) {
	t.Parallel()

	acc, err := chain.NewAccount(protocol.AddressFormatP2TR, mustDecodeHex(gPublicKeyHex))
	require.NoError(t, err, "a P2TR account of key G is well-formed; the refusal below is the family's")

	_, err = bitcoin.DeriveAddress(acc)
	require.ErrorIs(t, err, chain.ErrUnsupportedAddressFormat)
}

func TestDeriveAddressRefusesP2PKH(t *testing.T) {
	t.Parallel()

	acc, err := chain.NewAccount(protocol.AddressFormatP2PKH, mustDecodeHex(gPublicKeyHex))
	require.NoError(t, err)

	_, err = bitcoin.DeriveAddress(acc)
	require.ErrorIs(t, err, chain.ErrUnsupportedAddressFormat)
}

// TestDeriveAddressRefusesP2WSH pins the account-shape half of the gate: a
// script format derives no single-key suite, so the account it would name
// cannot exist -- chain.ValidateAccount refuses it before any script is
// built.
func TestDeriveAddressRefusesP2WSH(t *testing.T) {
	t.Parallel()

	acc := chain.Account{
		Format:    protocol.AddressFormatP2WSH,
		Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
		PublicKey: mustDecodeHex(gPublicKeyHex),
	}

	_, err := bitcoin.DeriveAddress(acc)
	require.ErrorIs(t, err, chain.ErrUnsupportedAddressFormat)
}

func TestDeriveAddressRefusesSchnorrSuite(t *testing.T) {
	t.Parallel()

	// A Schnorr-suite key on a SegWit format is a suite mismatch even though
	// both suites live on secp256k1: the account's suite must be exactly the
	// one its format's table row derives.
	acc := chain.Account{
		Format:    protocol.AddressFormatP2WPKH,
		Suite:     protocol.SuiteCBMPCSchnorrMPACv1,
		PublicKey: mustDecodeHex(gPublicKeyHex),
	}

	_, err := bitcoin.DeriveAddress(acc)
	require.ErrorIs(t, err, chain.ErrSuiteMismatch)
}

func TestDeriveAddressRefusesMalformedKey(t *testing.T) {
	t.Parallel()

	acc := chain.Account{
		Format:    protocol.AddressFormatP2WPKH,
		Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
		PublicKey: []byte{0x04, 0x01, 0x02},
	}

	_, err := bitcoin.DeriveAddress(acc)
	require.ErrorIs(t, err, chain.ErrPublicKeyMalformed)
}

func TestScriptForAddressRoundTrips(t *testing.T) {
	t.Parallel()

	vectors := loadAddressVectors(t)

	for _, tc := range vectors.Cases {
		format, ok := addressFormats()[tc.Format]
		require.True(t, ok, "unknown format in vectors: %q", tc.Format)

		params := paramsForFormatTest(tc.Format)

		script, err := bitcoin.ScriptForAddress(tc.Address, format)
		require.NoError(t, err, tc.Name)
		require.Equal(t, tc.ScriptPubKeyHex, hex.EncodeToString(script), tc.Name)

		addr, err := scriptBackToAddress(script, params)
		require.NoError(t, err, tc.Name)
		require.Equal(t, tc.Address, addr, tc.Name)
	}
}

func TestScriptForAddressRejectsMainnetAddressUnderTestnetFormat(t *testing.T) {
	t.Parallel()

	_, err := bitcoin.ScriptForAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
		protocol.AddressFormatP2WPKHTestnet)
	require.ErrorIs(t, err, chain.ErrRecipientInvalid)
}

func TestScriptForAddressRejectsGarbage(t *testing.T) {
	t.Parallel()

	_, err := bitcoin.ScriptForAddress("not-an-address", protocol.AddressFormatP2WPKH)
	require.ErrorIs(t, err, chain.ErrRecipientInvalid)
}

func TestScriptForAddressErrorDoesNotExposeRecipient(t *testing.T) {
	t.Parallel()

	recipient := "tb1qnotanaddress"
	script, err := bitcoin.ScriptForAddress(recipient, protocol.AddressFormatP2WPKHTestnet)
	require.Nil(t, script)
	require.ErrorIs(t, err, chain.ErrRecipientInvalid)
	require.NotContains(t, err.Error(), recipient)
}

// Reject bare public-key recipients without including key bytes in the error.
func TestScriptForAddressRefusesP2PKRecipient(t *testing.T) {
	t.Parallel()

	// The generator point, compressed and uncompressed, and a 33-byte
	// prefix-plus-zeros string that is not a curve point -- the shape whose
	// parser error names the x coordinate outright.
	compressed := "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	uncompressed := gPublicKeyHex
	notAPoint := "02" + "0000000000000000000000000000000000000000000000000000000000000000"

	for name, recipient := range map[string]string{
		"compressed key":     compressed,
		"uncompressed key":   uncompressed,
		"key off the curve":  notAPoint,
		"garbage in key hex": "02" + "zz79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			script, err := bitcoin.ScriptForAddress(recipient, protocol.AddressFormatP2WPKHTestnet)
			require.Error(t, err, "P2PK recipient %s produced a script", name)
			require.Nil(t, script, "P2PK recipient %s produced a script", name)
			require.ErrorIs(t, err, chain.ErrRecipientInvalid)

			require.NotContains(t, err.Error(), recipient,
				"the refusal echoed the recipient key back")
			require.NotContains(t, err.Error(), "public key: ",
				"the refusal carried the key parser's own text")
		})
	}
}

func TestScriptForAddressAcceptsForeignTypes(t *testing.T) {
	t.Parallel()

	// The recipient need not be SegWit, and need not be one of the formats
	// this package derives: ScriptForAddress picks the network from the
	// format and accepts any address type that decodes on it. The foreign
	// addresses are built here with btcutil's own constructors -- the
	// property under test is acceptance of the type, not the values, and
	// hand-typed base58 or bech32m checksums would be one more thing to get
	// wrong.
	mainnet := &chaincfg.MainNetParams

	p2pkh, err := btcaddress.NewAddressPubKeyHash(
		btcaddress.Hash160(mustDecodeHex(
			"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")),
		mainnet)
	require.NoError(t, err)

	p2wsh, err := btcaddress.NewAddressWitnessScriptHash(make([]byte, 32), mainnet)
	require.NoError(t, err)

	p2tr, err := btcaddress.NewAddressTaproot(make([]byte, 32), mainnet)
	require.NoError(t, err)

	foreign := []string{p2pkh.String(), p2wsh.String(), p2tr.String()}

	for _, addr := range foreign {
		script, err := bitcoin.ScriptForAddress(addr, protocol.AddressFormatP2WPKH)
		require.NoError(t, err, addr)
		require.NotEmpty(t, script, addr)
	}
}

func TestTestnetParamsCoverAllThreeReferences(t *testing.T) {
	t.Parallel()

	// testnet3, testnet4 and signet share one address encoding (hrp "tb",
	// the same version bytes), which is why the family keeps one
	// TestNet3Params for all three references. The tb1q vector decodes under
	// each of them, signet's own Params included.
	const tb1 = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"

	script, err := bitcoin.ScriptForAddress(tb1, protocol.AddressFormatP2WPKHTestnet)
	require.NoError(t, err)

	for _, params := range []*chaincfg.Params{
		&chaincfg.TestNet3Params,
		&chaincfg.SigNetParams,
	} {
		addr, err := btcaddress.DecodeAddress(tb1, params)
		require.NoError(t, err, params.Name)
		require.True(t, addr.IsForNet(params), params.Name)

		scriptFromParams, err := scriptBackToAddress(script, params)
		require.NoError(t, err, params.Name)
		require.Equal(t, tb1, scriptFromParams, params.Name)
	}
}

// TestScriptForAddressRefusesARegtestRecipient is gate B's regression (2026-09-20):
// a regtest bcrt1 address decodes as segwit and starts with 'b', and the
// dependency that took over parsing once labelled it mainnet without asking
// whether it belongs there. Under either served network the recipient is
// refused, because signing a mainnet payment to a regtest script burns the
// money and shows the manager a recipient the chain will never pay.
func TestScriptForAddressRefusesARegtestRecipient(t *testing.T) {
	t.Parallel()

	const regtest = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080" // P2WPKH of the BIP-173 key, bcrt HRP

	for _, format := range []protocol.AddressFormat{
		protocol.AddressFormatP2WPKH,
		protocol.AddressFormatP2WPKHTestnet,
	} {
		_, err := bitcoin.ScriptForAddress(regtest, format)
		require.ErrorIs(t, err, chain.ErrRecipientInvalid, format)
	}
}

// TestScriptForAddressAcceptsUpperCaseBech32 is gate B's second regression:
// BIP-173 allows an all-upper-case spelling (it is what QR encoders emit),
// and the script an upper-case recipient pays to is the same one as the
// lower-case spelling's. Mixed case stays refused.
func TestScriptForAddressAcceptsUpperCaseBech32(t *testing.T) {
	t.Parallel()

	cases := []struct {
		format protocol.AddressFormat
		lower  string
		upper  string
	}{
		{
			format: protocol.AddressFormatP2WPKH,
			lower:  "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
			upper:  "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
		},
		{
			format: protocol.AddressFormatP2WPKHTestnet,
			lower:  "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
			upper:  "TB1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KXPJZSX",
		},
	}

	for _, tc := range cases {
		fromLower, err := bitcoin.ScriptForAddress(tc.lower, tc.format)
		require.NoError(t, err, tc.lower)

		fromUpper, err := bitcoin.ScriptForAddress(tc.upper, tc.format)
		require.NoError(t, err, tc.upper)

		require.Equal(t, fromLower, fromUpper, tc.upper)
	}

	_, err := bitcoin.ScriptForAddress("bc1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", protocol.AddressFormatP2WPKH)
	require.ErrorIs(t, err, chain.ErrRecipientInvalid)
}

// paramsForFormatTest mirrors the vector case's network onto chaincfg.Params
// for the test-side round trip. It lives in the test because the network
// choice is what the case name records.
func paramsForFormatTest(format string) *chaincfg.Params {
	switch format {
	case "p2wpkh", "p2sh":
		return &chaincfg.MainNetParams
	default:
		return &chaincfg.TestNet3Params
	}
}

// scriptBackToAddress turns a scriptPubKey back into its address under
// params -- the second half of the round trip. Only the two shapes this
// package produces are handled.
func scriptBackToAddress(script []byte, params *chaincfg.Params) (string, error) {
	if len(script) == 22 && script[0] == 0x00 && script[1] == 0x14 {
		addr, err := btcaddress.NewAddressWitnessPubKeyHash(script[2:], params)
		if err != nil {
			return "", err
		}

		return addr.String(), nil
	}

	if len(script) == 23 && script[0] == 0xa9 && script[1] == 0x14 && script[22] == 0x87 {
		addr, err := btcaddress.NewAddressScriptHashFromHash(script[2:22], params)
		if err != nil {
			return "", err
		}

		return addr.String(), nil
	}

	return "", nil
}
