package secp256k1_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/secp256k1"
)

// derFixture mirrors the ASN.1 SEQUENCE{r, s} the package parses. It is
// defined independently of secp256k1's own (unexported) type so every
// fixture in this file is built by encoding/asn1 directly, never by any
// helper the package under test could quietly normalise on the way in.
type derFixture struct {
	R *big.Int
	S *big.Int
}

// toDER strips the recovery byte off a 65-byte go-ethereum signature and
// re-encodes (r, s) as DER. go-ethereum's crypto.Sign already returns
// R||S||V; feeding that straight into RecoverParity would prove nothing —
// the answer would already be sitting in the input. Every test below routes
// its signature through this helper so the search RecoverParity performs
// actually runs.
func toDER(t *testing.T, sig65 []byte) []byte {
	t.Helper()
	require.Len(t, sig65, 65,
		"toDER: signature has length %d, want 65", len(sig65))

	der, err := asn1.Marshal(derFixture{
		R: new(big.Int).SetBytes(sig65[:32]),
		S: new(big.Int).SetBytes(sig65[32:64]),
	})
	require.NoError(t, err,
		"toDER: asn1.Marshal: %v", err)

	return der
}

// TestRecoverParityCoversBothParityValues replaces a weaker, coin-flip
// version of this test. A single (key, digest) pair needs only one of
// v ∈ {0, 1}; whichever one it needs depends on a fresh random key, so a
// test that draws exactly one pair proves the search covers the domain only
// on the ~50% of runs where that draw happens to need the untried branch.
// A narrowed search (say, one that only ever tries v=0) would still pass
// half the time.
//
// This test instead draws fresh (key, digest) pairs, records which parity
// each one needs and got, and keeps drawing until both v=0 and v=1 have
// been observed and correctly recovered -- asserting domain coverage
// directly rather than making a miss merely improbable. The loop is bounded
// (fifty draws) so a genuinely broken search still fails instead of hanging.
//
// Go-ethereum's signing API supplies the expected recovery byte. This checks
// Ethereum API compatibility, not independence of the underlying crypto library.
func TestRecoverParityCoversBothParityValues(t *testing.T) {
	t.Parallel()

	const maxAttempts = 50

	digest := sha256.Sum256([]byte("recover parity: domain coverage"))
	seen := map[byte]bool{}
	for attempt := 0; attempt < maxAttempts && (!seen[0] || !seen[1]); attempt++ {
		priv, err := crypto.GenerateKey()
		require.NoError(t, err,
			"GenerateKey: %v", err)

		pubSEC1 := crypto.FromECDSAPub(&priv.PublicKey)

		sig65, err := crypto.Sign(digest[:], priv)
		require.NoError(t, err,
			"Sign: %v", err)

		wantV := sig65[64]

		der := toDER(t, sig65)

		gotV, err := secp256k1.RecoverParity(pubSEC1, digest, der)
		require.NoError(t, err,
			"RecoverParity: %v", err)
		require.Equal(t, wantV, gotV,
			"RecoverParity returned v=%d, go-ethereum's Sign produced v=%d", gotV, wantV)

		seen[gotV] = true
	}
	require.False(t, !seen[0] || !seen[1],
		"RecoverParity's search did not cover both parity values within %d attempts: saw %v",
		maxAttempts, seen)
}

// A signature from another key must fail instead of defaulting to parity zero.
func TestRecoverParityRejectsAForeignKey(t *testing.T) {
	t.Parallel()

	privA, err := crypto.GenerateKey()
	require.NoError(t, err,
		"GenerateKey (A): %v", err)

	privB, err := crypto.GenerateKey()
	require.NoError(t, err,
		"GenerateKey (B): %v", err)

	pubB := crypto.FromECDSAPub(&privB.PublicKey)

	digest := sha256.Sum256([]byte("recover parity: foreign key"))

	sig65, err := crypto.Sign(digest[:], privA)
	require.NoError(t, err,
		"Sign: %v", err)

	der := toDER(t, sig65)

	_, err = secp256k1.RecoverParity(pubB, digest, der)
	require.Error(t, err,
		"RecoverParity found a matching v for a signature made by a different key")
}

func TestRecoverParityRejectsAWrongDigest(t *testing.T) {
	t.Parallel()

	priv, err := crypto.GenerateKey()
	require.NoError(t, err,
		"GenerateKey: %v", err)

	pubSEC1 := crypto.FromECDSAPub(&priv.PublicKey)

	digest := sha256.Sum256([]byte("recover parity: wrong digest"))

	sig65, err := crypto.Sign(digest[:], priv)
	require.NoError(t, err,
		"Sign: %v", err)

	der := toDER(t, sig65)

	wrongDigest := digest
	wrongDigest[0] ^= 0xFF

	_, err = secp256k1.RecoverParity(pubSEC1, wrongDigest, der)
	require.Error(t, err,
		"RecoverParity found a matching v for a digest one byte away from the signed one")
}

// Build DER directly: signature serializers may normalize high-S back to low-S.
// Negating s modulo the group order preserves mathematical validity while
// exercising the low-S rejection policy.
func TestIsLowSRejectsAHighSSignature(t *testing.T) {
	t.Parallel()

	priv, err := crypto.GenerateKey()
	require.NoError(t, err,
		"GenerateKey: %v", err)

	digest := sha256.Sum256([]byte("is low s: high-s fixture"))

	sig65, err := crypto.Sign(digest[:], priv)
	require.NoError(t, err,
		"Sign: %v", err)

	sigR := new(big.Int).SetBytes(sig65[:32])
	sigS := new(big.Int).SetBytes(sig65[32:64])

	order := crypto.S256().Params().N
	halfOrder := new(big.Int).Rsh(order, 1)
	require.LessOrEqual(t, sigS.Cmp(halfOrder), 0,
		"test assumption violated: go-ethereum's Sign produced a high-S signature (s=%s)", sigS)

	highS := new(big.Int).Sub(order, sigS)
	require.Positive(t, highS.Cmp(halfOrder),
		"test assumption violated: order-s is not high-S (s=%s, order-s=%s)", sigS, highS)
	der, err := asn1.Marshal(derFixture{R: sigR, S: highS})
	require.NoError(t, err,
		"asn1.Marshal: %v", err)

	low, err := secp256k1.IsLowS(der)
	require.NoError(t, err,
		"IsLowS: %v", err)
	require.False(t, low,
		"IsLowS reported true for s = order - originalS, which sits above half the group order")
}

func TestIsLowSAcceptsALowSSignature(t *testing.T) {
	t.Parallel()

	priv, err := crypto.GenerateKey()
	require.NoError(t, err,
		"GenerateKey: %v", err)

	digest := sha256.Sum256([]byte("is low s: low-s fixture"))

	sig65, err := crypto.Sign(digest[:], priv)
	require.NoError(t, err,
		"Sign: %v", err)

	der := toDER(t, sig65)

	low, err := secp256k1.IsLowS(der)
	require.NoError(t, err,
		"IsLowS: %v", err)
	require.True(t, low,
		"IsLowS reported false for a signature libsecp256k1 produced, which is always low-S")
}

func TestVerifyAcceptsAValidSignature(t *testing.T) {
	t.Parallel()

	priv, err := crypto.GenerateKey()
	require.NoError(t, err,
		"GenerateKey: %v", err)

	pubSEC1 := crypto.FromECDSAPub(&priv.PublicKey)

	digest := sha256.Sum256([]byte("verify: happy path"))

	sig65, err := crypto.Sign(digest[:], priv)
	require.NoError(t, err,
		"Sign: %v", err)

	der := toDER(t, sig65)

	err = secp256k1.Verify(pubSEC1, digest, der)
	require.NoError(t, err,
		"Verify rejected a genuine signature: %v", err)
}

func TestValidatePublicKeyReportsKeyMalformedForEveryRefusal(t *testing.T) {
	t.Parallel()

	priv, err := crypto.GenerateKey()
	require.NoError(t, err,
		"GenerateKey: %v", err)

	valid := crypto.FromECDSAPub(&priv.PublicKey)
	require.NoError(t, secp256k1.ValidatePublicKey(valid))

	// A well-shaped 65-byte 0x04-prefixed point whose coordinates do not
	// satisfy y^2 = x^3 + 7: same length, same prefix, not on the curve.
	offCurve := append([]byte(nil), valid...)
	offCurve[64] ^= 0x01

	cases := map[string][]byte{
		"off the curve": offCurve,
		"wrong length":  valid[:len(valid)-1],
		"compressed":    crypto.CompressPubkey(&priv.PublicKey),
		"empty":         nil,
	}

	for name, key := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := secp256k1.ValidatePublicKey(key)
			require.Error(t, err,
				"ValidatePublicKey accepted a key that is %s", name)
			require.ErrorIs(t, err, secp256k1.ErrKeyMalformed,
				"a key that is %s must be reported as a malformed key, not as something else", name)
		})
	}
}

// The signature and curve point are valid, but the compressed encoding must
// be rejected: accepting two encodings would allow the same key to produce
// different certificate hashes.
func TestVerifyRejectsACompressedKeyOfTheSamePoint(t *testing.T) {
	t.Parallel()

	priv, err := crypto.GenerateKey()
	require.NoError(t, err,
		"GenerateKey: %v", err)

	uncompressed := crypto.FromECDSAPub(&priv.PublicKey)
	compressed := crypto.CompressPubkey(&priv.PublicKey)

	digest := sha256.Sum256([]byte("verify: compressed key of the same point"))

	sig65, err := crypto.Sign(digest[:], priv)
	require.NoError(t, err,
		"Sign: %v", err)

	der := toDER(t, sig65)

	require.NoError(t, secp256k1.Verify(uncompressed, digest, der),
		"the uncompressed form of the same key must still verify")

	err = secp256k1.Verify(compressed, digest, der)
	require.Error(t, err,
		"Verify accepted a compressed public key")
	require.ErrorIs(t, err, secp256k1.ErrSignatureInvalid)
}

func TestVerifyRejectsATamperedSignature(t *testing.T) {
	t.Parallel()

	priv, err := crypto.GenerateKey()
	require.NoError(t, err,
		"GenerateKey: %v", err)

	pubSEC1 := crypto.FromECDSAPub(&priv.PublicKey)

	digest := sha256.Sum256([]byte("verify: tampered"))

	sig65, err := crypto.Sign(digest[:], priv)
	require.NoError(t, err,
		"Sign: %v", err)

	// Flip a bit in r after signing: an unrelated, well-formed-looking (r, s)
	// pair that must not verify.
	sig65[0] ^= 0xFF

	der := toDER(t, sig65)

	err = secp256k1.Verify(pubSEC1, digest, der)
	require.Error(t, err,
		"Verify accepted a signature with a tampered r")
	require.ErrorIs(t, err, secp256k1.ErrSignatureInvalid)
}

func TestParseDERRejectsGarbageBytes(t *testing.T) {
	t.Parallel()
	_, err := secp256k1.ParseDER([]byte{0xDE, 0xAD, 0xBE, 0xEF})
	require.Error(t, err,
		"ParseDER accepted bytes that are not a DER SEQUENCE at all")
	require.ErrorIs(t, err, secp256k1.ErrSignatureMalformed)
}

// TestParseDERRejectsANonPositiveComponent closes a canonicality gap: DER
// INTEGER is two's-complement, so a single byte 0x80 with no zero padding is
// a syntactically valid encoding of r = -128, and (*big.Int).Bytes returns
// the absolute value -- so without a sign check, ParseDER would silently
// turn r = -128 into the byte 0x80, indistinguishable from a legitimate
// r = 128. One signature value would then have two encodings.
func TestParseDERRejectsANonPositiveComponent(t *testing.T) {
	t.Parallel()

	negR := big.NewInt(-128)
	der, err := asn1.Marshal(derFixture{R: negR, S: big.NewInt(5)})
	require.NoError(t, err,
		"asn1.Marshal: %v", err)

	// Confirm the fixture is genuinely negative at the point ParseDER would
	// see it -- round-trip it back through asn1.Unmarshal the same way
	// ParseDER does, rather than trusting the *big.Int that built it.
	var roundTrip derFixture

	_, err = asn1.Unmarshal(der, &roundTrip)
	require.NoError(t, err,
		"asn1.Unmarshal (sanity check): %v", err)
	require.Equal(t, -1, roundTrip.R.Sign(),
		"test assumption violated: fixture's r unmarshals with sign %d, want -1", roundTrip.R.Sign())

	_, err = secp256k1.ParseDER(der)
	require.Error(t, err,
		"ParseDER accepted a negative-encoded r component")
	require.ErrorIs(t, err, secp256k1.ErrSignatureMalformed)
}

// TestParseDERRejectsAnOversizedComponent targets the fixed-size [64]byte
// return value directly: a component wider than 32 bytes must be rejected
// with an error, not copied into the array at a negative start index. This
// package parses signatures out of attestations in certificates --
// adversarial input by design -- so an unguarded oversized component is a
// crash, not a cosmetic bug.
func TestParseDERRejectsAnOversizedComponent(t *testing.T) {
	t.Parallel()

	oversized := new(big.Int).Lsh(big.NewInt(1), 33*8) // needs 34 bytes, not <= 32
	der, err := asn1.Marshal(derFixture{R: oversized, S: big.NewInt(1)})
	require.NoError(t, err,
		"asn1.Marshal: %v", err)

	_, err = secp256k1.ParseDER(der)
	require.Error(t, err,
		"ParseDER accepted an r component wider than 32 bytes")
	require.ErrorIs(t, err, secp256k1.ErrSignatureMalformed)
}

func TestParseDERRejectsTrailingBytes(t *testing.T) {
	t.Parallel()

	priv, err := crypto.GenerateKey()
	require.NoError(t, err,
		"GenerateKey: %v", err)

	digest := sha256.Sum256([]byte("parse der: trailing bytes"))

	sig65, err := crypto.Sign(digest[:], priv)
	require.NoError(t, err,
		"Sign: %v", err)

	der := append(toDER(t, sig65), 0xFF)

	_, err = secp256k1.ParseDER(der)
	require.Error(t, err,
		"ParseDER accepted a trailing byte after a well-formed SEQUENCE")
	require.ErrorIs(t, err, secp256k1.ErrSignatureMalformed)
}

// hostileDER re-encodes a valid signature with one mutation applied inside
// the SEQUENCE, so every test below provokes the same class of defect: bytes
// the SEQUENCE's own length covers but the {r, s} pair does not account for.
// The mutations keep the SEQUENCE self-consistent -- its declared length
// matches the bytes present -- so a parser that only walks the two INTEGERs
// never notices them.
func hostileDER(t *testing.T, sig65 []byte, mutate func(der []byte) []byte) []byte {
	t.Helper()

	return mutate(toDER(t, sig65))
}

// TestParseDERRejectsBytesHiddenInsideTheSequence is the gate review's own
// reproduction: the SEQUENCE's length is raised by one and a 0xFF rides
// inside it, after the s INTEGER. encoding/asn1's struct decoding reads r and
// s and ignores the rest of a SEQUENCE it was not declared against, so a
// parser that stops at the two components accepts the mutation -- and the
// signature it parses is the original, byte for byte, under a wrapper that
// is not the canonical encoding of anything. ParseDER must refuse it, and
// equally refuse to bless the untouched form it was derived from.
func TestParseDERRejectsBytesHiddenInsideTheSequence(t *testing.T) {
	t.Parallel()

	priv, err := crypto.GenerateKey()
	require.NoError(t, err, "GenerateKey: %v", err)

	digest := sha256.Sum256([]byte("parse der: bytes hidden inside the sequence"))
	sig65, err := crypto.Sign(digest[:], priv)
	require.NoError(t, err, "Sign: %v", err)

	der := hostileDER(t, sig65, func(der []byte) []byte {
		require.Equal(t, byte(0x30), der[0],
			"test assumption violated: fixture does not start with a SEQUENCE tag")

		// Sanity control: the untouched form parses, so the refusal below is
		// the mutation's and not the fixture's.
		_, parseErr := secp256k1.ParseDER(der)
		require.NoError(t, parseErr,
			"test assumption violated: the untouched fixture does not parse")

		out := bytes.Clone(der)
		out[1]++ // the SEQUENCE declares one byte more ...

		// ... and the byte rides inside it.
		return append(out, 0xFF)
	})

	_, err = secp256k1.ParseDER(der)
	require.Error(t, err,
		"ParseDER accepted bytes hiding inside the SEQUENCE, after the s INTEGER")
	require.ErrorIs(t, err, secp256k1.ErrSignatureMalformed)
}

// TestParseDERRejectsAnExtraIntegerInsideTheSequence extends the same class
// to a third INTEGER: still well-formed ASN.1, still one {r, s} pair to a
// parser that stops reading after the declared fields, still not the
// canonical encoding of a two-component signature.
func TestParseDERRejectsAnExtraIntegerInsideTheSequence(t *testing.T) {
	t.Parallel()

	priv, err := crypto.GenerateKey()
	require.NoError(t, err, "GenerateKey: %v", err)

	digest := sha256.Sum256([]byte("parse der: extra integer inside the sequence"))
	sig65, err := crypto.Sign(digest[:], priv)
	require.NoError(t, err, "Sign: %v", err)

	der := hostileDER(t, sig65, func(der []byte) []byte {
		body := der[2:]                                    // the SEQUENCE's contents: INTEGER r || INTEGER s
		body = append(bytes.Clone(body), 0x02, 0x01, 0x01) // a third INTEGER, value 1

		return append([]byte{0x30, byte(len(body))}, body...)
	})

	_, err = secp256k1.ParseDER(der)
	require.Error(t, err,
		"ParseDER accepted a SEQUENCE carrying a third INTEGER")
	require.ErrorIs(t, err, secp256k1.ErrSignatureMalformed)
}

// TestParseDERRejectsANonMinimalComponentLength pins canonicality inside the
// components too: DER requires an INTEGER's content to be minimal, and a
// leading zero beyond the one the sign bit demands is the padding DER
// forbids. encoding/asn1 decodes the padded form to the very same big.Int,
// so only a comparison against the canonical re-encoding can see it.
func TestParseDERRejectsANonMinimalComponentLength(t *testing.T) {
	t.Parallel()

	priv, err := crypto.GenerateKey()
	require.NoError(t, err, "GenerateKey: %v", err)

	digest := sha256.Sum256([]byte("parse der: padded component"))
	sig65, err := crypto.Sign(digest[:], priv)
	require.NoError(t, err, "Sign: %v", err)

	der := hostileDER(t, sig65, func(der []byte) []byte {
		// r's INTEGER: tag 0x02, its length byte, then its content. Re-emit
		// it with one extra leading zero in the content -- one byte more
		// than minimal whatever the sign bit is.
		contentLen := int(der[3])
		content := der[4 : 4+contentLen]

		padded := append([]byte{0x00}, content...)
		body := append([]byte{0x02, byte(len(padded))}, padded...)
		body = append(body, der[4+contentLen:]...) // s's INTEGER, untouched

		return append([]byte{0x30, byte(len(body))}, body...)
	})

	_, err = secp256k1.ParseDER(der)
	require.Error(t, err,
		"ParseDER accepted an INTEGER padded past its minimal length")
	require.ErrorIs(t, err, secp256k1.ErrSignatureMalformed)
}

// negateS re-encodes der with s replaced by n-s, through encoding/asn1
// directly. Routing the fixture through cb-mpc or dcrd's Serialize would
// re-normalise it back to low-S and make both tests below tautologies --
// the same trap TestIsLowSRejectsAHighSSignature already documents.
//
// The two assertions are the fixture's own sanity check: they fail loudly if
// the signature handed in was already high-S, in which case negating it
// would quietly produce a low-S fixture and the tests built on it would
// assert nothing.
func negateS(t *testing.T, der []byte) []byte {
	t.Helper()

	var sig derFixture

	rest, err := asn1.Unmarshal(der, &sig)
	require.NoError(t, err,
		"negateS: asn1.Unmarshal: %v", err)
	require.Empty(t, rest,
		"negateS: %d trailing byte(s) after the SEQUENCE", len(rest))

	order := crypto.S256().Params().N
	halfOrder := new(big.Int).Rsh(order, 1)
	require.LessOrEqual(t, sig.S.Cmp(halfOrder), 0,
		"negateS: input s is already above half the order (s=%s); negating it would yield low-S", sig.S)

	negated := new(big.Int).Sub(order, sig.S)
	require.Positive(t, negated.Cmp(halfOrder),
		"negateS: order-s is not high-S (s=%s, order-s=%s)", sig.S, negated)
	out, err := asn1.Marshal(derFixture{R: sig.R, S: negated})
	require.NoError(t, err,
		"negateS: asn1.Marshal: %v", err)

	return out
}

// TestVerifyRejectsAHighSSignatureThatIsOtherwiseValid pins the malleability
// rejection Verify used to inherit. go-ethereum's nocgo VerifySignature
// rejects malleable signatures with an explicit `s.IsOverHalfOrder()` check,
// carrying the comment "Reject malleable signatures. libsecp256k1 does this
// check but decred doesn't." Verify got that rejection for free. After the
// migration off go-ethereum it must be ours, spelled out -- and this is the
// test that says so: the certificate's activation-signature check runs
// through here.
func TestVerifyRejectsAHighSSignatureThatIsOtherwiseValid(t *testing.T) {
	t.Parallel()

	priv, err := crypto.GenerateKey()
	require.NoError(t, err,
		"GenerateKey: %v", err)

	digest := sha256.Sum256([]byte("high-s must not verify"))

	sig65, err := crypto.Sign(digest[:], priv)
	require.NoError(t, err,
		"Sign: %v", err)

	lowDER := toDER(t, sig65)

	err = secp256k1.Verify(crypto.FromECDSAPub(&priv.PublicKey), digest, lowDER)
	require.NoError(t, err,
		"the low-S control signature must verify: %v", err)

	// Flip s to n-s. The pair (r, n-s) is a mathematically valid signature
	// for the same key and digest -- that is exactly what malleability
	// means -- so a Verify that dropped the check would accept it.
	highDER := negateS(t, lowDER)

	err = secp256k1.Verify(crypto.FromECDSAPub(&priv.PublicKey), digest, highDER)
	require.Error(t, err,
		"Verify accepted a high-S signature; malleability rejection was lost in the migration")
	require.ErrorIs(t, err, secp256k1.ErrSignatureInvalid)
}

// TestRecoverParityStillAcceptsAHighSSignature is the mirror image, and the
// reason it is a separate test: RecoverParity must NOT gain the low-S check.
// go-ethereum's Ecrecover does not perform it, and evm.Assemble calls IsLowS
// separately before RecoverParity. Adding the check here would silently
// change which of the two reports a high-S signature and with which code.
func TestRecoverParityStillAcceptsAHighSSignature(t *testing.T) {
	t.Parallel()

	priv, err := crypto.GenerateKey()
	require.NoError(t, err,
		"GenerateKey: %v", err)

	digest := sha256.Sum256([]byte("recover parity ignores S normalisation"))

	sig65, err := crypto.Sign(digest[:], priv)
	require.NoError(t, err,
		"Sign: %v", err)

	// Negating s flips the recovered parity, so the expected answer is the
	// opposite bit -- not an error.
	highDER := negateS(t, toDER(t, sig65))

	got, err := secp256k1.RecoverParity(crypto.FromECDSAPub(&priv.PublicKey), digest, highDER)
	require.NoError(t, err,
		"RecoverParity rejected a high-S signature: %v", err)
	{
		want := sig65[64] ^ 1
		require.Equal(t, want, got,
			"RecoverParity(high-S) = %d, want %d", got, want)
	}
}

// secp256k1VectorCase is one row of testdata/vectors/secp256k1.json. Every
// row is run through all four exported functions; an empty *_error means
// the call must succeed, any other value names the sentinel error the
// failure must wrap. The two pointer fields are nil exactly when the
// corresponding call must fail, and the test enforces that pairing so a row
// cannot quietly assert nothing.
type secp256k1VectorCase struct {
	Name               string `json:"name"`
	DERHex             string `json:"der_hex"`
	ParseDERError      string `json:"parse_der_error"`
	RSHex              string `json:"rs_hex"`
	IsLowS             *bool  `json:"is_low_s"`
	VerifyError        string `json:"verify_error"`
	RecoverParity      *int   `json:"recover_parity"`
	RecoverParityError string `json:"recover_parity_error"`
}

type secp256k1VectorFile struct {
	Note           string                `json:"note"`
	DigestPreimage string                `json:"digest_preimage"`
	DigestHex      string                `json:"digest_hex"`
	PublicKeyHex   string                `json:"public_key_hex"`
	Cases          []secp256k1VectorCase `json:"cases"`
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()

	raw, err := hex.DecodeString(s)
	require.NoError(t, err,
		"decoding hex %q: %v", s, err)

	return raw
}

// requireCode checks err against a recorded expectation and reports whether
// the call succeeded. It is deliberately strict in both directions: a
// recorded success that errors fails, and a recorded failure that succeeds
// fails too, with the code compared exactly rather than merely "some error".
//
// sentinels maps the name a vector row records onto the error that row's
// failure must wrap.
func sentinels(name string) error {
	switch name {
	case "ErrSignatureMalformed":
		return secp256k1.ErrSignatureMalformed
	case "ErrSignatureInvalid":
		return secp256k1.ErrSignatureInvalid
	default:
		return nil
	}
}

func requireCode(t *testing.T, what string, err error, want string) bool {
	t.Helper()

	if want == "" {
		require.NoError(t, err,
			"%s: unexpected error: %v", what, err)

		return true
	}
	require.Error(t, err,
		"%s: succeeded, want error %s", what, want)

	target := sentinels(want)
	require.Error(t, target, "%s: vector names an unknown sentinel %q", what, want)
	require.ErrorIs(t, err, target, "%s: want %s, got %v", what, want, err)

	return false
}

// TestVectorFileReproducesTheCases reads testdata/vectors/secp256k1.json and
// replays every recorded case through ParseDER, IsLowS, Verify and
// RecoverParity. Without this test the vector file is a comment nobody
// checks, not a check -- and the file is the only artifact of this package
// that outlives its implementation: it was produced by coincurve and
// pure-Python ecdsa, so it stays a valid expectation across any future
// change of secp256k1 library.
func TestVectorFileReproducesTheCases(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/secp256k1.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file secp256k1VectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)
	require.Len(t, file.Cases, 7,
		"secp256k1.json has %d cases, want 7: a case was added or removed. "+
			"Update this count deliberately — each case pins a distinct property "+
			"(valid low-S, high-S twin, s=0, r=n, s=n, r=n+1, r=s=1).", len(file.Cases))
	{
		// The digest is recorded twice, as a preimage and as its hash, so the
		// file states where it came from and the statement is checked rather
		// than trusted.
		got := sha256.Sum256([]byte(file.DigestPreimage))
		require.Equal(t, file.DigestHex, hex.EncodeToString(got[:]),
			"digest_hex is not SHA-256 of digest_preimage %q:\n got %x\nwant %s",
			file.DigestPreimage, got, file.DigestHex)
	}

	pubSEC1 := mustDecodeHex(t, file.PublicKeyHex)

	var digest [32]byte

	copy(digest[:], mustDecodeHex(t, file.DigestHex))

	for _, tc := range file.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()

			// Guard the row's own shape first: a nil expectation beside an
			// empty error code would let the case skip its assertion.
			parses := tc.ParseDERError == ""
			require.False(t, parses != (tc.IsLowS != nil) || parses != (tc.RSHex != ""),
				"vector row is inconsistent: parse_der_error=%q but is_low_s=%v, rs_hex=%q",
				tc.ParseDERError, tc.IsLowS, tc.RSHex)
			require.Equal(t, tc.RecoverParity != nil, tc.RecoverParityError == "",
				"vector row is inconsistent: recover_parity_error=%q but recover_parity=%v",
				tc.RecoverParityError, tc.RecoverParity)

			der := mustDecodeHex(t, tc.DERHex)

			rsBytes, err := secp256k1.ParseDER(der)
			if requireCode(t, "ParseDER", err, tc.ParseDERError) {
				{
					got := hex.EncodeToString(rsBytes[:])
					require.Equal(t, tc.RSHex, got,
						"ParseDER R||S mismatch\n got %s\nwant %s", got, tc.RSHex)
				}
			}

			// IsLowS's only failure mode is ParseDER's, so it shares that
			// expectation -- and asserting it here is what would catch the
			// cutoff moving between the two.
			low, err := secp256k1.IsLowS(der)
			if requireCode(t, "IsLowS", err, tc.ParseDERError) {
				require.Equal(t, *tc.IsLowS, low,
					"IsLowS = %v, want %v", low, *tc.IsLowS)
			}

			requireCode(t, "Verify", secp256k1.Verify(pubSEC1, digest, der), tc.VerifyError)

			parity, err := secp256k1.RecoverParity(pubSEC1, digest, der)
			if requireCode(t, "RecoverParity", err, tc.RecoverParityError) {
				require.Equal(t, *tc.RecoverParity, int(parity),
					"RecoverParity = %d, want %d", parity, *tc.RecoverParity)
			}
		})
	}
}
