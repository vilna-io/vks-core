package support_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/support"
)

// The seeds of the test hub key and of an unrelated key.
const (
	hubSeed   byte = 0x31
	otherSeed byte = 0x42
)

func keypairFromSeed(t *testing.T, seed byte) (identity.PublicKey, identity.PrivateKey) {
	t.Helper()

	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))

	pub, ok := priv.Public().(ed25519.PublicKey)
	require.True(t, ok, "ed25519.PrivateKey.Public did not return an ed25519.PublicKey")

	return identity.PublicKey(pub), identity.PrivateKey(priv)
}

func signedFixturePolicy(t *testing.T) (*support.Policy, identity.PublicKey) {
	t.Helper()

	pub, priv := keypairFromSeed(t, hubSeed)
	fixture := fixturePolicy()

	p, err := support.NewPolicy(priv, fixture.HubID, fixture.IssuedAtUnixMs, fixture.Lines)
	require.NoError(t, err)

	return p, pub
}

func TestNewPolicySignsAndVerifies(t *testing.T) {
	t.Parallel()

	p, pub := signedFixturePolicy(t)
	require.Equal(t, support.PolicyVersion, p.Version)
	require.Equal(t, fixturePolicy().Lines, p.Lines)
	require.NoError(t, p.Verify(pub))

	other, _ := keypairFromSeed(t, otherSeed)
	require.ErrorIs(t, p.Verify(other), support.ErrSignatureInvalid)
}

func TestNewPolicyRefusesAnInvalidPolicy(t *testing.T) {
	t.Parallel()

	_, priv := keypairFromSeed(t, hubSeed)
	fixture := fixturePolicy()

	_, err := support.NewPolicy(priv, uuid.Nil, fixture.IssuedAtUnixMs, fixture.Lines)
	require.ErrorIs(t, err, support.ErrInvalid)

	_, err = support.NewPolicy(priv, fixture.HubID, fixture.IssuedAtUnixMs, nil)
	require.ErrorIs(t, err, support.ErrInvalid)
}

func TestNewPolicyCopiesTheLines(t *testing.T) {
	t.Parallel()

	_, priv := keypairFromSeed(t, hubSeed)
	fixture := fixturePolicy()

	p, err := support.NewPolicy(priv, fixture.HubID, fixture.IssuedAtUnixMs, fixture.Lines)
	require.NoError(t, err)

	fixture.Lines[0].Detail = "changed by the caller"
	require.Equal(t, fixturePolicy().Lines, p.Lines)
}

func TestPolicyCanonicalRoundTrip(t *testing.T) {
	t.Parallel()

	p, pub := signedFixturePolicy(t)
	encoded := p.Canonical()

	decoded, err := support.DecodePolicy(encoded)
	require.NoError(t, err)
	require.Nil(t, decoded.IdentitySignature)
	require.Equal(t, encoded, decoded.Canonical())

	want := *p
	want.IdentitySignature = nil
	require.Equal(t, &want, decoded)

	decoded.IdentitySignature = p.IdentitySignature
	require.NoError(t, decoded.Verify(pub))
}

func TestDecodePolicyOwnsItsBytes(t *testing.T) {
	t.Parallel()

	p, _ := signedFixturePolicy(t)
	encoded := p.Canonical()

	decoded, err := support.DecodePolicy(encoded)
	require.NoError(t, err)

	for i := range encoded {
		encoded[i] = 0
	}

	require.Equal(t, p.Lines, decoded.Lines)
	require.Equal(t, p.HubID, decoded.HubID)
}

// TestPolicyVerifyCoversEveryField changes one field at a time, including
// each of the eight fields of a line: every change breaks the signature.
func TestPolicyVerifyCoversEveryField(t *testing.T) {
	t.Parallel()

	cases := map[string]func(p *support.Policy){
		"hub id":                     func(p *support.Policy) { p.HubID[15] ^= 1 },
		"issued at":                  func(p *support.Policy) { p.IssuedAtUnixMs ^= 1 },
		"line major":                 func(p *support.Policy) { p.Lines[1].Line.Major ^= 1 },
		"line minor":                 func(p *support.Policy) { p.Lines[1].Line.Minor ^= 1 },
		"line latest patch":          func(p *support.Policy) { p.Lines[1].LatestPatch ^= 1 },
		"line released at":           func(p *support.Policy) { p.Lines[1].ReleasedAtUnixMs ^= 1 },
		"line supported until":       func(p *support.Policy) { p.Lines[0].SupportedUntilUnixMs ^= 1 },
		"line minimum patch":         func(p *support.Policy) { p.Lines[1].MinimumPatch ^= 1 },
		"line minimum patch from":    func(p *support.Policy) { p.Lines[1].MinimumPatchFromUnixMs ^= 1 },
		"line detail":                func(p *support.Policy) { p.Lines[1].Detail = "0.10.2 fixes a signing bug!" },
		"line dropped":               func(p *support.Policy) { p.Lines = p.Lines[1:] },
		"signature":                  func(p *support.Policy) { p.IdentitySignature[0] ^= 1 },
		"signature truncated":        func(p *support.Policy) { p.IdentitySignature = p.IdentitySignature[1:] },
		"signature missing":          func(p *support.Policy) { p.IdentitySignature = nil },
		"line detail grows by space": func(p *support.Policy) { p.Lines[0].Detail += " " },
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p, pub := signedFixturePolicy(t)
			p.Lines = append([]support.PolicyLine(nil), p.Lines...)
			p.IdentitySignature = append([]byte(nil), p.IdentitySignature...)
			mutate(p)
			require.ErrorIs(t, p.Verify(pub), support.ErrSignatureInvalid)
		})
	}
}

func TestPolicyVerifyRefusesAnotherVersion(t *testing.T) {
	t.Parallel()

	p, pub := signedFixturePolicy(t)
	p.Version = support.PolicyVersion + 1
	require.ErrorIs(t, p.Verify(pub), support.ErrUnsupported)
}

func TestDecodePolicyRefusesAnotherVersion(t *testing.T) {
	t.Parallel()

	p := fixturePolicy()
	p.Version = support.PolicyVersion + 1

	_, err := support.DecodePolicy(p.Canonical())
	require.ErrorIs(t, err, support.ErrUnsupported)

	// The version is read before anything else: the rest of the body is
	// not looked at.
	_, err = support.DecodePolicy(canonical.New().Uint64(support.PolicyVersion + 1).Finish())
	require.ErrorIs(t, err, support.ErrUnsupported)

	_, err = support.DecodePolicy(canonical.New().Uint64(0).Finish())
	require.ErrorIs(t, err, support.ErrUnsupported)
}

func TestDecodePolicyRefusesMalformedBytes(t *testing.T) {
	t.Parallel()

	p := fixturePolicy()
	encoded := p.Canonical()

	cases := map[string][]byte{
		"empty":           nil,
		"trailing bytes":  append(append([]byte(nil), encoded...), 0),
		"cut short":       encoded[:len(encoded)-1],
		"line of seven":   policyWithLineFields(p, 7),
		"line of nine":    policyWithLineFields(p, 9),
		"extra field":     policyWithExtraField(p),
		"missing lines":   canonical.New().Uint64(p.Version).Bytes(p.HubID[:]).Int64(p.IssuedAtUnixMs).Finish(),
		"short hub id":    policyWithHubID(p, p.HubID[:15]),
		"line not nested": policyWithLineElement(p, []byte{0x08}),
	}

	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := support.DecodePolicy(raw)
			require.ErrorIs(t, err, support.ErrInvalid)
		})
	}
}

func TestDecodePolicyRunsValidate(t *testing.T) {
	t.Parallel()

	for name, mutate := range policyShapeRefusals() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p := fixturePolicy()
			mutate(p)

			_, err := support.DecodePolicy(p.Canonical())
			require.ErrorIs(t, err, support.ErrInvalid)
		})
	}
}

// encodeLineFields writes the first count fields of a line in wire order;
// past the eighth it repeats a zero.
func encodeLineFields(line support.PolicyLine, count int) []byte {
	fields := []func(e *canonical.Encoder){
		func(e *canonical.Encoder) { e.Uint64(line.Line.Major) },
		func(e *canonical.Encoder) { e.Uint64(line.Line.Minor) },
		func(e *canonical.Encoder) { e.Uint64(line.LatestPatch) },
		func(e *canonical.Encoder) { e.Int64(line.ReleasedAtUnixMs) },
		func(e *canonical.Encoder) { e.Int64(line.SupportedUntilUnixMs) },
		func(e *canonical.Encoder) { e.Uint64(line.MinimumPatch) },
		func(e *canonical.Encoder) { e.Int64(line.MinimumPatchFromUnixMs) },
		func(e *canonical.Encoder) { e.String(line.Detail) },
	}

	enc := canonical.New()
	for i := range count {
		if i < len(fields) {
			fields[i](enc)
		} else {
			enc.Uint64(0)
		}
	}

	return enc.Finish()
}

func policyWithLines(p *support.Policy, hubID []byte, elements [][]byte) *canonical.Encoder {
	return canonical.New().
		Uint64(p.Version).
		Bytes(hubID).
		Int64(p.IssuedAtUnixMs).
		Repeated(len(elements), func(i int, sub *canonical.Encoder) { sub.Nested(elements[i]) })
}

func policyWithLineFields(p *support.Policy, lastLineFields int) []byte {
	elements := make([][]byte, len(p.Lines))
	for i, line := range p.Lines {
		elements[i] = encodeLineFields(line, 8)
	}

	elements[len(elements)-1] = encodeLineFields(p.Lines[len(p.Lines)-1], lastLineFields)

	return policyWithLines(p, p.HubID[:], elements).Finish()
}

func policyWithExtraField(p *support.Policy) []byte {
	elements := make([][]byte, len(p.Lines))
	for i, line := range p.Lines {
		elements[i] = encodeLineFields(line, 8)
	}

	return policyWithLines(p, p.HubID[:], elements).Uint64(0).Finish()
}

func policyWithHubID(p *support.Policy, hubID []byte) []byte {
	elements := make([][]byte, len(p.Lines))
	for i, line := range p.Lines {
		elements[i] = encodeLineFields(line, 8)
	}

	return policyWithLines(p, hubID, elements).Finish()
}

func policyWithLineElement(p *support.Policy, element []byte) []byte {
	return policyWithLines(p, p.HubID[:], [][]byte{element}).Finish()
}

// TestPolicyEncodingMatchesTheWireOrder pins the field order: the policy
// fields, then each line as one element of a repeated field.
func TestPolicyEncodingMatchesTheWireOrder(t *testing.T) {
	t.Parallel()

	p := fixturePolicy()
	require.Equal(t, policyWithLineFields(p, 8), p.Canonical())
}

// policyVectorFile mirrors testdata/vectors/support_policy.json.
type policyVectorFile struct {
	Domain       string           `json:"domain"`
	SeedHex      string           `json:"seed_hex"`
	PublicKeyHex string           `json:"identity_public_key_hex"`
	Version      uint64           `json:"version"`
	HubID        string           `json:"hub_id"`
	IssuedAt     int64            `json:"issued_at_unix_ms"`
	Lines        []policyLineJSON `json:"lines"`
	CanonicalHex string           `json:"canonical_hex"`
	SignatureHex string           `json:"identity_signature_hex"`
}

type policyLineJSON struct {
	Major                  uint64 `json:"major"`
	Minor                  uint64 `json:"minor"`
	LatestPatch            uint64 `json:"latest_patch"`
	ReleasedAtUnixMs       int64  `json:"released_at_unix_ms"`
	SupportedUntilUnixMs   int64  `json:"supported_until_unix_ms"`
	MinimumPatch           uint64 `json:"minimum_patch"`
	MinimumPatchFromUnixMs int64  `json:"minimum_patch_from_unix_ms"`
	Detail                 string `json:"detail"`
}

func TestPolicyVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	var file policyVectorFile

	readVector(t, "support_policy.json", &file)

	require.Equal(t, "VKS_SUPPORT_POLICY_V1", file.Domain)
	require.Equal(t, support.PolicyVersion, file.Version)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, file.SeedHex))
	require.Equal(t, file.PublicKeyHex, hex.EncodeToString(pub))

	lines := make([]support.PolicyLine, len(file.Lines))
	for i, line := range file.Lines {
		lines[i] = support.PolicyLine{
			Line:                   support.Line{Major: line.Major, Minor: line.Minor},
			LatestPatch:            line.LatestPatch,
			ReleasedAtUnixMs:       line.ReleasedAtUnixMs,
			SupportedUntilUnixMs:   line.SupportedUntilUnixMs,
			MinimumPatch:           line.MinimumPatch,
			MinimumPatchFromUnixMs: line.MinimumPatchFromUnixMs,
			Detail:                 line.Detail,
		}
	}

	got, err := support.NewPolicy(priv, uuid.MustParse(file.HubID), file.IssuedAt, lines)
	require.NoError(t, err)
	require.Equal(t, file.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, file.SignatureHex, hex.EncodeToString(got.IdentitySignature))

	decoded, err := support.DecodePolicy(mustDecodeHex(t, file.CanonicalHex))
	require.NoError(t, err)

	decoded.IdentitySignature = mustDecodeHex(t, file.SignatureHex)
	require.NoError(t, decoded.Verify(pub))
}

func readVector(t *testing.T, name string, into any) {
	t.Helper()

	raw, err := os.ReadFile("../testdata/vectors/" + name)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, into))
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()

	raw, err := hex.DecodeString(s)
	require.NoError(t, err)

	return raw
}

func mustSeedByte(t *testing.T, seedHex string) byte {
	t.Helper()

	seed := mustDecodeHex(t, seedHex)
	require.Len(t, seed, ed25519.SeedSize)
	require.Equal(t, bytes.Repeat(seed[:1], ed25519.SeedSize), seed,
		"the recorded seed is not one repeated byte, the only shape this test rebuilds")

	return seed[0]
}
