package secp256k1_test

import (
	"crypto/sha256"
	"encoding/asn1"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/secp256k1"
)

// TestRecoverableSignatureReproducesTheSixtyFiveByteForm is the assembly
// vector evm/assemble_test.go works from: go-ethereum signs a digest -- an
// independently written implementation, so the expected 65 bytes are an
// oracle, not this package's own output echoed back -- the DER form without
// the recovery byte goes in, and the R||S||V that comes out must equal
// go-ethereum's own byte for byte: same r, same s, and the same v. Both
// parity values are drawn for the reason
// TestRecoverParityCoversBothParityValues draws them: a single (key, digest)
// pair exercises only whichever v it happens to need, so a search narrowed
// to one branch would still pass half the time. This test is also the one
// the assembly's cross-check mutation must fail: any corruption of how r, s
// and v are copied into the result shows up here as a byte difference
// against the oracle.
func TestRecoverableSignatureReproducesTheSixtyFiveByteForm(t *testing.T) {
	t.Parallel()

	digest := sha256.Sum256([]byte("recoverable signature: assembly vector"))
	seen := map[byte]bool{}

	const maxAttempts = 50

	for attempt := 0; attempt < maxAttempts && (!seen[0] || !seen[1]); attempt++ {
		priv, err := crypto.GenerateKey()
		require.NoError(t, err, "GenerateKey: %v", err)

		pub := crypto.FromECDSAPub(&priv.PublicKey)

		want, err := crypto.Sign(digest[:], priv)
		require.NoError(t, err, "Sign: %v", err)

		got, err := secp256k1.RecoverableSignature(pub, digest, toDER(t, want))
		require.NoError(t, err, "RecoverableSignature: %v", err)

		require.Equal(t, want, got[:],
			"R||S||V differs from go-ethereum's own: got v=%d, want v=%d", got[64], want[64])

		seen[got[64]] = true
	}

	require.True(t, seen[0] && seen[1],
		"both parity values were not covered within %d attempts: saw %v", maxAttempts, seen)
}

// Mathematically valid high-S signatures must still be rejected by policy.
func TestRecoverableSignatureRejectsHighS(t *testing.T) {
	t.Parallel()

	priv, err := crypto.GenerateKey()
	require.NoError(t, err, "GenerateKey: %v", err)

	pub := crypto.FromECDSAPub(&priv.PublicKey)

	digest := sha256.Sum256([]byte("recoverable signature: high S"))

	sig65, err := crypto.Sign(digest[:], priv)
	require.NoError(t, err, "Sign: %v", err)

	// Flip s to its high-S complement: n - s, where n is the curve order.
	// go-ethereum's Sign always returns the low-S candidate, so this is the
	// only way to construct a high-S fixture without a non-normalising
	// signer of our own. The complement still verifies under the same key
	// and digest, so every check downstream of the low-S gate would accept
	// it.
	highS := new(big.Int).Sub(crypto.S256().Params().N, new(big.Int).SetBytes(sig65[32:64]))

	der, err := asn1.Marshal(derFixture{
		R: new(big.Int).SetBytes(sig65[:32]),
		S: highS,
	})
	require.NoError(t, err, "asn1.Marshal: %v", err)

	_, err = secp256k1.RecoverableSignature(pub, digest, der)
	require.ErrorIs(t, err, secp256k1.ErrSignatureInvalid)
}

func TestRecoverableSignatureRejectsAForeignKey(t *testing.T) {
	t.Parallel()

	signer, err := crypto.GenerateKey()
	require.NoError(t, err, "GenerateKey (signer): %v", err)

	other, err := crypto.GenerateKey()
	require.NoError(t, err, "GenerateKey (other): %v", err)

	otherPub := crypto.FromECDSAPub(&other.PublicKey)

	digest := sha256.Sum256([]byte("recoverable signature: foreign key"))

	sig65, err := crypto.Sign(digest[:], signer)
	require.NoError(t, err, "Sign: %v", err)

	_, err = secp256k1.RecoverableSignature(otherPub, digest, toDER(t, sig65))
	require.ErrorIs(t, err, secp256k1.ErrSignatureInvalid)
}

func TestRecoverableSignatureRejectsAMalformedSignature(t *testing.T) {
	t.Parallel()

	priv, err := crypto.GenerateKey()
	require.NoError(t, err, "GenerateKey: %v", err)

	pub := crypto.FromECDSAPub(&priv.PublicKey)

	digest := sha256.Sum256([]byte("recoverable signature: malformed"))

	// A SEQUENCE declaring one INTEGER where the signature's two must be:
	// well-formed ASN.1, and no signature.
	truncated := []byte{0x30, 0x03, 0x02, 0x01, 0x01}

	_, err = secp256k1.RecoverableSignature(pub, digest, truncated)
	require.ErrorIs(t, err, secp256k1.ErrSignatureMalformed)
}
