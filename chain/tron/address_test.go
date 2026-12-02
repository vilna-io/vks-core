package tron_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
	"golang.org/x/crypto/sha3"

	"github.com/vilna-io/vks-core/chain/tron"
)

// gPublicKeyHex is the SEC1 uncompressed secp256k1 public key for private
// key 1 (the generator point G) -- the same well-formed key used throughout
// this file wherever a test needs a valid key to isolate the behaviour it
// is actually checking, and the same key chain/evm's address tests use.
const gPublicKeyHex = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
	"483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err,
		"test fixture: invalid hex %q: %v", s, err)

	return b
}

type tronAddressVectorFile struct {
	Note  string              `json:"note"`
	Cases []tronAddressVector `json:"cases"`
}

type tronAddressVector struct {
	Name              string `json:"name"`
	PrivateKeyDecimal string `json:"private_key_decimal"`
	PublicKeyHex      string `json:"public_key_hex"`
	Address           string `json:"address"`
}

// TestDeriveAddressMatchesVector reads testdata/vectors/tron_address.json
// and checks DeriveAddress against every recorded public-key -> address
// pair. Without this test the vector file is a comment nobody checks, not a
// check.
func TestDeriveAddressMatchesVector(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("testdata/vectors/tron_address.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file tronAddressVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)
	require.Len(t, file.Cases, 3,
		"tron_address.json has %d cases, want 3: a case was added or removed. "+
			"Each case reuses a key chain/evm's vector file also pins, keeping the "+
			"two families' addresses cross-checkable.", len(file.Cases))

	for _, tc := range file.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()

			acc := chain.Account{
				Format:    protocol.AddressFormatTron,
				Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
				PublicKey: mustDecodeHex(t, tc.PublicKeyHex),
			}

			got, err := tron.DeriveAddress(acc)
			require.NoError(t, err,
				"DeriveAddress: %v", err)
			require.Equal(t, tc.Address, got,
				"address mismatch\n got %s\nwant %s", got, tc.Address)
		})
	}
}

// TestDeriveAddressRejectsUnsupportedFormat catches a derivation whose
// format guard has been weakened or removed -- e.g. the check inverted, or
// dropped entirely and every format silently deriving a Tron address. The
// account carries a foreign format with the ECDSA suite Tron itself uses,
// so a derivation that looked past the format at the suite alone would
// accept it: the public key is the well-formed G point, so a failure here
// can only come from the format gate.
func TestDeriveAddressRejectsUnsupportedFormat(t *testing.T) {
	t.Parallel()

	cases := map[string]protocol.AddressFormat{
		"another family's mainnet format": protocol.AddressFormatEVM,
		"another family's testnet format": protocol.AddressFormatP2WPKH,
	}

	for name, format := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			acc := chain.Account{
				Format:    format,
				Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
				PublicKey: mustDecodeHex(t, gPublicKeyHex),
			}

			_, err := tron.DeriveAddress(acc)
			require.Error(t, err,
				"want error for a non-Tron address format, got nil")
			require.ErrorIs(t, err, chain.ErrUnsupportedAddressFormat,
				"want chain.ErrUnsupportedAddressFormat, got %v", err)
		})
	}
}

// TestDeriveAddressRefusesSchnorrSuite catches a derivation whose suite
// check has been weakened, removed, or downgraded to a curve check. The
// first case is the one that matters most: SuiteCBMPCSchnorrMPACv1 shares
// secp256k1 with the ECDSA suite the Tron format actually derives, so a
// check that compared curves instead of exact suites would wrongly accept
// it. The public key is the well-formed G point in both subtests, to
// isolate the suite comparison from key validation.
func TestDeriveAddressRefusesSchnorrSuite(t *testing.T) {
	t.Parallel()

	cases := map[string]protocol.Suite{
		"same curve, wrong suite (Schnorr)": protocol.SuiteCBMPCSchnorrMPACv1,
		"foreign curve (EdDSA)":             protocol.SuiteCBMPCEddsaMPACv1,
	}

	for name, suite := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			acc := chain.Account{
				Format:    protocol.AddressFormatTron,
				Suite:     suite,
				PublicKey: mustDecodeHex(t, gPublicKeyHex),
			}

			_, err := tron.DeriveAddress(acc)
			require.Error(t, err,
				"want error for suite %q, got nil", suite)
			require.ErrorIs(t, err, chain.ErrSuiteMismatch,
				"want chain.ErrSuiteMismatch, got %v", err)
		})
	}
}

// TestDeriveAddressRefusesCompressedKey catches a key-shape check that
// accepts the 33-byte compressed SEC1 form. Tron addresses come from the
// uncompressed point's coordinates; a compressed key has no Y coordinate to
// hash, so accepting one here would mean deriving a byte string that is not
// an address of anything.
func TestDeriveAddressRefusesCompressedKey(t *testing.T) {
	t.Parallel()

	cases := map[string][]byte{
		"compressed with prefix 0x02": append([]byte{0x02}, make([]byte, 32)...),
		"compressed with prefix 0x03": append([]byte{0x03}, make([]byte, 32)...),
	}

	for name, pub := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			acc := chain.Account{
				Format:    protocol.AddressFormatTron,
				Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
				PublicKey: pub,
			}

			_, err := tron.DeriveAddress(acc)
			require.Error(t, err,
				"want error, got nil")
			require.ErrorIs(t, err, chain.ErrPublicKeyMalformed,
				"want chain.ErrPublicKeyMalformed, got %v", err)
		})
	}
}

// TestAddressBytesRoundTrip pins the raw layout behind the Base58Check
// string: AddressBytes of a derived address returns exactly 21 bytes, whose
// first byte is the 0x41 Tron prefix and whose tail is the Keccak-256 hash
// the derivation started from. This is the parse direction rebuildIntent
// relies on when it validates an intent's To.
func TestAddressBytesRoundTrip(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("testdata/vectors/tron_address.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file tronAddressVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)

	for _, tc := range file.Cases {
		t.Run(tc.Address, func(t *testing.T) {
			t.Parallel()

			pub := mustDecodeHex(t, tc.PublicKeyHex)

			h := sha3.NewLegacyKeccak256()
			h.Write(pub[1:])
			want := append([]byte{0x41}, h.Sum(nil)[12:]...)

			got, err := tron.AddressBytes(tc.Address)
			require.NoError(t, err,
				"AddressBytes: %v", err)
			require.Equal(t, want, got,
				"raw address mismatch\n got %x\nwant %x", got, want)
		})
	}
}

// TestAddressBytesRefusesBadChecksum catches a parser that skips the
// Base58Check checksum verification or the prefix check. Both subtests hand
// over a string that still decodes to the right length: one with a mutated
// payload byte (checksum mismatch), one with characters base58 does not
// carry at all (decode failure). A parser that returned bytes for either
// would let an intent name a recipient no node would credit.
func TestAddressBytesRefusesBadChecksum(t *testing.T) {
	t.Parallel()

	corrupted := []byte("TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC")
	require.Equal(t, byte('C'), corrupted[len(corrupted)-1],
		"test fixture: expected the vector address to end in 'C'")
	corrupted[len(corrupted)-1] = 'D' // valid base58 digit, wrong checksum

	nonBase58 := []byte("TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC")
	nonBase58[len(nonBase58)-1] = '0' // valid ASCII, excluded from the base58 alphabet

	cases := map[string]string{
		"mutated payload byte": string(corrupted),
		"non-base58 character": string(nonBase58),
	}

	for name, addr := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := tron.AddressBytes(addr)
			require.Error(t, err,
				"want error, got nil")
			require.ErrorIs(t, err, chain.ErrRecipientInvalid,
				"want chain.ErrRecipientInvalid, got %v", err)
		})
	}
}
