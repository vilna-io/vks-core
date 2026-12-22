package secp256k1_test

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/secp256k1"
)

// The generator point G in both SEC1 forms.
const (
	compressedGHex   = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	uncompressedGHex = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
		"483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
	// fieldPrimeHex is p = 2^256 - 2^32 - 977, the order of secp256k1's base field.
	fieldPrimeHex = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"
)

// xOnCurve reports, by Euler's criterion, whether x^3 + 7 is a square modulo
// p, that is whether some point of secp256k1 has x (reduced modulo p) as its
// x coordinate. The negative cases below use it to show that the property
// they rely on actually holds, rather than asserting it.
func xOnCurve(t *testing.T, xCoordinate *big.Int) bool {
	t.Helper()

	p, ok := new(big.Int).SetString(fieldPrimeHex, 16)
	require.True(t, ok)

	rhs := new(big.Int).Exp(xCoordinate, big.NewInt(3), p)
	rhs.Add(rhs, big.NewInt(7)).Mod(rhs, p)

	exponent := new(big.Int).Rsh(new(big.Int).Sub(p, big.NewInt(1)), 1)

	return new(big.Int).Exp(rhs, exponent, p).Cmp(big.NewInt(1)) == 0
}

func compressedWithX(prefix byte, x *big.Int) []byte {
	out := make([]byte, secp256k1.CompressedPublicKeySize)
	out[0] = prefix
	x.FillBytes(out[1:])

	return out
}

func TestValidateCompressedPoint(t *testing.T) {
	t.Parallel()

	generator := mustDecodeHex(t, compressedGHex)
	require.NoError(t, secp256k1.ValidateCompressedPoint(generator))

	// -G has the same x and the other parity.
	minusG := append([]byte{0x03}, generator[1:]...)
	require.NoError(t, secp256k1.ValidateCompressedPoint(minusG))

	p, ok := new(big.Int).SetString(fieldPrimeHex, 16)
	require.True(t, ok)

	require.False(t, xOnCurve(t, big.NewInt(0)), "the x = 0 case needs 7 to be a non-square modulo p")

	// x = p + 1 reduces to 1, and 1^3 + 7 = 8 is a square: only the
	// "x below p" rule refuses it, not the curve equation.
	pPlusOne := new(big.Int).Add(p, big.NewInt(1))
	require.True(t, xOnCurve(t, pPlusOne), "the x = p + 1 case needs x mod p to be on the curve")

	hybrid := mustDecodeHex(t, uncompressedGHex)
	hybrid[0] = 0x06 // SEC1 hybrid form, even y: the parser takes it, this function must not

	for name, bad := range map[string][]byte{
		"empty":          nil,
		"uncompressed":   mustDecodeHex(t, uncompressedGHex),
		"hybrid":         hybrid,
		"prefix 0x04":    append([]byte{0x04}, generator[1:]...),
		"prefix 0x00":    append([]byte{0x00}, generator[1:]...),
		"x = 0":          compressedWithX(0x02, big.NewInt(0)),
		"x = p":          compressedWithX(0x02, p),
		"x = p + 1":      compressedWithX(0x02, pPlusOne),
		"32 bytes":       generator[:32],
		"34 bytes":       append(append([]byte(nil), generator...), 0x00),
		"65 bytes, 0x02": append([]byte{0x02}, mustDecodeHex(t, uncompressedGHex)[1:]...),
	} {
		require.ErrorIs(t, secp256k1.ValidateCompressedPoint(bad), secp256k1.ErrKeyMalformed, name)
	}
}
