package keyprofile_test

import (
	"crypto/ed25519"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"
)

// vectorFile mirrors testdata/vectors/keyprofile.json.
type vectorFile struct {
	Note     string          `json:"note"`
	Profiles []vectorProfile `json:"profiles"`
}

type vectorProfile struct {
	Name         string         `json:"name"`
	Suite        protocol.Suite `json:"suite"`
	Curve        protocol.Curve `json:"curve"`
	PublicKeyHex string         `json:"public_key_hex"`
	MessageHex   string         `json:"message_hex"`
	SignatureHex string         `json:"signature_hex"`
}

func readVectors(t *testing.T) vectorFile {
	t.Helper()

	raw, err := os.ReadFile("../testdata/vectors/keyprofile.json")
	require.NoError(t, err)

	var file vectorFile
	require.NoError(t, json.Unmarshal(raw, &file))
	require.Len(t, file.Profiles, 2,
		"one triple per profile that can verify today; adding a third is a deliberate edit")

	return file
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}

// TestForEverySuite states which curve each declared suite's profile is on,
// and that an undeclared suite has no profile at all. The Schnorr suite
// shares secp256k1 with the ECDSA one, which is the case a curve-keyed
// lookup would get wrong.
func TestForEverySuite(t *testing.T) {
	t.Parallel()

	want := map[protocol.Suite]protocol.Curve{
		protocol.SuiteCBMPCEcdsaMPACv1:   protocol.CurveSecp256k1,
		protocol.SuiteCBMPCSchnorrMPACv1: protocol.CurveSecp256k1,
		protocol.SuiteCBMPCEddsaMPACv1:   protocol.CurveEd25519,
	}

	//nolint:staticcheck // covers the deprecated protocol.Suites alias of SuiteValues until the alias is removed
	require.Len(t, want, len(protocol.Suites()),
		"this test does not cover every declared suite")

	//nolint:staticcheck // covers the deprecated protocol.Suites alias of SuiteValues until the alias is removed
	for _, suite := range protocol.Suites() {
		profile, ok := keyprofile.For(suite)
		require.True(t, ok, "suite %s has no key profile", suite)
		require.Equal(t, want[suite], profile.Curve(), "suite %s", suite)

		curve, ok := protocol.CurveOf(suite)
		require.True(t, ok)
		require.Equal(t, curve, profile.Curve(),
			"suite %s: the profile and protocol.CurveOf disagree about the curve", suite)
	}

	_, ok := keyprofile.For("nonesuch/v1")
	require.False(t, ok, "an undeclared suite was given a key profile")
}

// TestVectorFileReproducesVerification runs each recorded triple through the
// profile its suite selects.
func TestVectorFileReproducesVerification(t *testing.T) {
	t.Parallel()

	for _, vector := range readVectors(t).Profiles {
		profile, ok := keyprofile.For(vector.Suite)
		require.True(t, ok, "%s: no profile for suite %s", vector.Name, vector.Suite)
		require.Equal(t, vector.Curve, profile.Curve(), vector.Name)

		pub := mustHex(t, vector.PublicKeyHex)
		require.NoError(t, profile.ValidatePublicKey(pub), vector.Name)
		require.NoError(t,
			profile.Verify(pub, mustHex(t, vector.MessageHex), mustHex(t, vector.SignatureHex)),
			vector.Name)
	}
}

func secp256k1Profile(t *testing.T) (keyprofile.Profile, vectorProfile) {
	t.Helper()

	vector := readVectors(t).Profiles[0]
	require.Equal(t, protocol.SuiteCBMPCEcdsaMPACv1, vector.Suite)

	profile, ok := keyprofile.For(vector.Suite)
	require.True(t, ok)

	return profile, vector
}

func ed25519Profile(t *testing.T) (keyprofile.Profile, vectorProfile) {
	t.Helper()

	vector := readVectors(t).Profiles[1]
	require.Equal(t, protocol.SuiteCBMPCEddsaMPACv1, vector.Suite)

	profile, ok := keyprofile.For(vector.Suite)
	require.True(t, ok)

	return profile, vector
}

// TestSecp256k1RejectsCompressedKey is the reason this profile exists rather
// than a bare call to dcrd: dcrd's own parser accepts the 33-byte compressed
// form, and two encodings of one key would give one account two public-key
// bytes -- and so two certificate hashes -- for the same key.
func TestSecp256k1RejectsCompressedKey(t *testing.T) {
	t.Parallel()

	profile, vector := secp256k1Profile(t)
	uncompressed := mustHex(t, vector.PublicKeyHex)

	compressed := make([]byte, 33)
	compressed[0] = 0x02 + uncompressed[64]&1
	copy(compressed[1:], uncompressed[1:33])

	require.ErrorIs(t, profile.ValidatePublicKey(compressed), keyprofile.ErrKeyMalformed)
	require.ErrorIs(t,
		profile.Verify(compressed, mustHex(t, vector.MessageHex), mustHex(t, vector.SignatureHex)),
		keyprofile.ErrKeyMalformed)
}

// TestSecp256k1RejectsOffCurvePoint feeds a well-shaped 65-byte SEC1 point
// whose coordinates do not satisfy the curve equation.
func TestSecp256k1RejectsOffCurvePoint(t *testing.T) {
	t.Parallel()

	profile, vector := secp256k1Profile(t)

	offCurve := mustHex(t, vector.PublicKeyHex)
	offCurve[64] ^= 0x01 // y is now some other value; x is unchanged

	require.ErrorIs(t, profile.ValidatePublicKey(offCurve), keyprofile.ErrKeyMalformed)
	require.ErrorIs(t,
		profile.Verify(offCurve, mustHex(t, vector.MessageHex), mustHex(t, vector.SignatureHex)),
		keyprofile.ErrKeyMalformed)
}

// TestSecp256k1VerifyRequires32ByteMessage: this profile's message is a
// digest, not a message. Accepting any other length would mean the caller,
// not the profile, decided what was hashed.
func TestSecp256k1VerifyRequires32ByteMessage(t *testing.T) {
	t.Parallel()

	profile, vector := secp256k1Profile(t)
	pub := mustHex(t, vector.PublicKeyHex)
	sig := mustHex(t, vector.SignatureHex)
	digest := mustHex(t, vector.MessageHex)

	for _, message := range [][]byte{nil, {}, digest[:31], append(append([]byte{}, digest...), 0x00)} {
		require.ErrorIs(t, profile.Verify(pub, message, sig), keyprofile.ErrMessageLength,
			"a %d-byte message was accepted as a digest", len(message))
	}

	require.NoError(t, profile.Verify(pub, digest, sig))
}

// TestSecp256k1RejectsHighS mutates the vector's own signature into its
// mathematically valid malleable twin (s -> n - s). Both sign the same
// statement under the same key, and accepting both would give one signed
// statement two encodings.
func TestSecp256k1RejectsHighS(t *testing.T) {
	t.Parallel()

	profile, vector := secp256k1Profile(t)

	var parsed struct {
		R *big.Int
		S *big.Int
	}

	rest, err := asn1.Unmarshal(mustHex(t, vector.SignatureHex), &parsed)
	require.NoError(t, err)
	require.Empty(t, rest)

	// n, the order of secp256k1's group.
	order, ok := new(big.Int).SetString(
		"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
	require.True(t, ok)

	parsed.S = new(big.Int).Sub(order, parsed.S)

	highS, err := asn1.Marshal(parsed)
	require.NoError(t, err)

	require.ErrorIs(t,
		profile.Verify(mustHex(t, vector.PublicKeyHex), mustHex(t, vector.MessageHex), highS),
		keyprofile.ErrSignatureInvalid)
}

// TestEd25519RejectsNonCanonicalPoint is the check the standard library does
// not make: crypto/ed25519 accepts a public key whose y is at or above the
// field prime, reducing it silently, so two distinct encodings would verify
// the same signatures and hash to two different account fingerprints.
func TestEd25519RejectsNonCanonicalPoint(t *testing.T) {
	t.Parallel()

	profile, vector := ed25519Profile(t)

	for _, name := range []string{
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p + 1
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = 2^255 - 1
	} {
		key := mustHex(t, name)
		require.ErrorIs(t, profile.ValidatePublicKey(key), keyprofile.ErrKeyMalformed,
			"non-canonical y accepted: %s", name)
		require.ErrorIs(t,
			profile.Verify(key, mustHex(t, vector.MessageHex), mustHex(t, vector.SignatureHex)),
			keyprofile.ErrKeyMalformed, "non-canonical y accepted by Verify: %s", name)
	}
}

// TestEd25519RejectsOffCurvePoint: y = 2 is below the field prime and still
// has no x, because (y^2 - 1)/(d*y^2 + 1) is not a square mod p. Canonicity
// alone would let it through.
func TestEd25519RejectsOffCurvePoint(t *testing.T) {
	t.Parallel()

	profile, _ := ed25519Profile(t)

	key := make([]byte, ed25519.PublicKeySize)
	key[0] = 0x02

	require.ErrorIs(t, profile.ValidatePublicKey(key), keyprofile.ErrKeyMalformed)
}

// TestEd25519VerifiesArbitraryLengthMessage: unlike the ECDSA profile, this
// one signs the message itself -- Ed25519 hashes internally -- so no length
// is special. The empty case is RFC 8032 section 7.1 TEST 1 verbatim.
func TestEd25519VerifiesArbitraryLengthMessage(t *testing.T) {
	t.Parallel()

	profile, _ := ed25519Profile(t)

	rfc8032Test1Public := mustHex(t, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	rfc8032Test1Signature := mustHex(t,
		"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e0652249015"+
			"55fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")

	require.NoError(t, profile.Verify(rfc8032Test1Public, nil, rfc8032Test1Signature),
		"the empty message is RFC 8032 TEST 1 and must verify")

	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 0x07
	priv := ed25519.NewKeyFromSeed(seed)

	pub, ok := priv.Public().(ed25519.PublicKey)
	require.True(t, ok)

	for _, size := range []int{0, 32, 1232} {
		message := make([]byte, size)
		for i := range message {
			message[i] = byte(i % 251)
		}

		require.NoError(t, profile.Verify(pub, message, ed25519.Sign(priv, message)),
			"a %d-byte message did not verify", size)
	}
}

// TestVerifyRejectsWrongKey: a signature that verifies under its own key
// must not verify under another well-formed key of the same profile.
func TestVerifyRejectsWrongKey(t *testing.T) {
	t.Parallel()

	secp, secpVector := secp256k1Profile(t)

	// The generator's double, 2G: a valid point that is not the vector's key.
	otherSECP := mustHex(t,
		"04c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"+
			"1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a")
	require.NoError(t, secp.ValidatePublicKey(otherSECP))
	require.ErrorIs(t,
		secp.Verify(otherSECP, mustHex(t, secpVector.MessageHex), mustHex(t, secpVector.SignatureHex)),
		keyprofile.ErrSignatureInvalid)

	ed, edVector := ed25519Profile(t)

	otherEd := mustHex(t, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	require.NoError(t, ed.ValidatePublicKey(otherEd))
	require.ErrorIs(t,
		ed.Verify(otherEd, mustHex(t, edVector.MessageHex), mustHex(t, edVector.SignatureHex)),
		keyprofile.ErrSignatureInvalid)
}
