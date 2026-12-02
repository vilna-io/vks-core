package evm_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/evm"
)

// gPublicKeyHex is the SEC1 uncompressed secp256k1 public key for private
// key 1 (the generator point G) -- the same well-formed key used throughout
// this file wherever a test needs a valid key to isolate the behaviour it
// is actually checking.
const gPublicKeyHex = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
	"483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err,
		"test fixture: invalid hex %q: %v", s, err)

	return b
}

// TestDeriveAddressRejectsUnsupportedFormat catches a derivation whose
// format gate has been weakened or removed -- e.g. the check inverted, or
// dropped entirely and every format silently deriving an EVM address. The
// account carries a foreign format with the ECDSA suite EVM itself uses, so
// a derivation that looked past the format at the suite alone would accept
// it: the public key is the well-formed G point, so a failure here can only
// come from the format gate.
func TestDeriveAddressRejectsUnsupportedFormat(t *testing.T) {
	t.Parallel()

	cases := map[string]protocol.AddressFormat{
		"another family's mainnet format": protocol.AddressFormatP2WPKH,
		"another family's testnet format": protocol.AddressFormatP2SHTestnet,
	}

	for name, format := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			acc := chain.Account{
				Format:    format,
				Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
				PublicKey: mustDecodeHex(t, gPublicKeyHex),
			}

			_, err := evm.DeriveAddress(acc)
			require.Error(t, err,
				"want error for a non-EVM address format, got nil")
			require.ErrorIs(t, err, chain.ErrUnsupportedAddressFormat,
				"want chain.ErrUnsupportedAddressFormat, got %v", err)
		})
	}
}

// TestDeriveAddressRejectsASuiteTheFormatDoesNotDerive catches a derivation
// whose suite check has been weakened, removed, or downgraded to a curve
// check. The first case is the one that matters most:
// SuiteCBMPCSchnorrMPACv1 shares secp256k1 with the ECDSA suite the EVM
// format actually derives, so a check that compared curves instead of exact
// suites would wrongly accept it. The public key is the well-formed G point
// in both subtests, to isolate the suite comparison from key validation.
func TestDeriveAddressRejectsASuiteTheFormatDoesNotDerive(t *testing.T) {
	t.Parallel()

	cases := map[string]protocol.Suite{
		"same curve, wrong suite (Schnorr)": protocol.SuiteCBMPCSchnorrMPACv1,
		"foreign curve (EdDSA)":             protocol.SuiteCBMPCEddsaMPACv1,
	}

	for name, suite := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			acc := chain.Account{
				Format:    protocol.AddressFormatEVM,
				Suite:     suite,
				PublicKey: mustDecodeHex(t, gPublicKeyHex),
			}

			_, err := evm.DeriveAddress(acc)
			require.Error(t, err,
				"want error for suite %q, got nil", suite)
			require.ErrorIs(t, err, chain.ErrSuiteMismatch,
				"want chain.ErrSuiteMismatch, got %v", err)
		})
	}
}

func TestDeriveAddressRejectsBadPublicKey(t *testing.T) {
	t.Parallel()

	cases := map[string][]byte{
		"empty":          {},
		"compressed":     make([]byte, 33),
		"wrong prefix":   append([]byte{0x03}, make([]byte, 64)...),
		"one byte short": append([]byte{0x04}, make([]byte, 63)...),
	}
	for name, pub := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			acc := chain.Account{
				Format:    protocol.AddressFormatEVM,
				Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
				PublicKey: pub,
			}
			_, err := evm.DeriveAddress(acc)
			require.Error(t, err,
				"want error, got nil")
			require.ErrorIs(t, err, chain.ErrPublicKeyMalformed,
				"want chain.ErrPublicKeyMalformed, got %v", err)
		})
	}
}

type evmAddressVectorFile struct {
	Note  string             `json:"note"`
	Cases []evmAddressVector `json:"cases"`
}

type evmAddressVector struct {
	Name              string `json:"name"`
	PrivateKeyDecimal string `json:"private_key_decimal"`
	PublicKeyHex      string `json:"public_key_hex"`
	Address           string `json:"address"`
}

// TestVectorFileReproducesTheEncoding reads testdata/vectors/evm_address.json
// and checks DeriveAddress against every recorded public-key -> address pair.
// Without this test the vector file is a comment nobody checks, not a check.
func TestVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("testdata/vectors/evm_address.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file evmAddressVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)
	require.Len(t, file.Cases, 4,
		"evm_address.json has %d cases, want 4: a case was added or removed. "+
			"Update this count deliberately — each case pins a distinct property "+
			"(generator point, second key, mixed-case checksum, digits-only address).", len(file.Cases))

	for _, tc := range file.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()

			pub := mustDecodeHex(t, tc.PublicKeyHex)
			acc := chain.Account{
				Format:    protocol.AddressFormatEVM,
				Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
				PublicKey: pub,
			}
			got, err := evm.DeriveAddress(acc)
			require.NoError(t, err,
				"DeriveAddress: %v", err)
			require.Equal(t, tc.Address, got,
				"address mismatch\n got %s\nwant %s", got, tc.Address)
		})
	}
}
