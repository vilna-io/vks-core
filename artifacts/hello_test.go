package artifacts_test

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/support"
)

func testSignerRelease() support.Release { return support.Release{Major: 0, Minor: 10, Patch: 0} }

func testHubRelease() support.Release { return support.Release{Major: 0, Minor: 11, Patch: 0} }

func testCapabilities() []support.Capability {
	return []support.Capability{support.AccountDKGV1, support.FamilyV1(protocol.FamilyEVM)}
}

func testStatus() support.Status {
	return support.Status{
		State:                support.StateUpdateAvailable,
		LatestRelease:        support.Release{Major: 0, Minor: 11, Patch: 0},
		SupportedUntilUnixMs: demoCreatedAtUnixMs + 86_400_000,
		UpdateRequired:       true,
		Reason:               support.ReasonPatchRequired,
		Detail:               "0.10.2 fixes a signing bug",
	}
}

func newTestSignerHello(
	t *testing.T, priv identity.PrivateKey, release support.Release, capabilities []support.Capability,
) (*artifacts.SignerHelloBody, error) {
	t.Helper()

	return artifacts.NewSignerHelloBody(
		priv, testUUID(t, 1), testUUID(t, 2), []byte("nonce-0123456789abcdef"), 7, demoCreatedAtUnixMs,
		release, capabilities)
}

func newTestHubHello(
	t *testing.T, priv identity.PrivateKey, hubPub identity.PublicKey, status support.Status,
) (*artifacts.HubHelloBody, error) {
	t.Helper()

	return artifacts.NewHubHelloBody(
		priv, testUUID(t, 2), testUUID(t, 1), hubPub, []byte("nonce-fedcba9876543210"), demoCreatedAtUnixMs,
		testHubRelease(), status)
}

func TestSignerHelloBodyRoundTripsAndVerifies(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	b, err := newTestSignerHello(t, priv, testSignerRelease(), testCapabilities())
	require.NoError(t, err)

	require.Equal(t, uint64(2), artifacts.SignerHelloBodyVersion)
	require.Equal(t, artifacts.SignerHelloBodyVersion, b.Version)
	require.Equal(t, protocol.SignerProtocolV2, b.ProtocolVersion)
	require.Equal(t, testSignerRelease(), b.Release)
	require.Equal(t, testCapabilities(), b.Capabilities)
	require.NoError(t, b.Verify(pub))
}

func TestSignerHelloBodyAcceptsNoCapabilities(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	b, err := newTestSignerHello(t, priv, testSignerRelease(), nil)
	require.NoError(t, err)
	require.NoError(t, b.Verify(pub))
}

// TestSignerHelloBodyOwnsCapabilities: the signed list cannot change behind
// the body's back through the caller's slice.
func TestSignerHelloBodyOwnsCapabilities(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)
	capabilities := testCapabilities()

	b, err := newTestSignerHello(t, priv, testSignerRelease(), capabilities)
	require.NoError(t, err)

	capabilities[0] = support.VaultAcceptV1
	require.Equal(t, support.AccountDKGV1, b.Capabilities[0])
	require.NoError(t, b.Verify(pub))
}

// TestSignerHelloBodyCoversFreshnessAndFencing: the hub nonce is what makes a
// recorded hello unusable on another connection, and the session generation
// is what fences an older stream. Neither may be rewritten after signing.
func TestSignerHelloBodyCoversFreshnessAndFencing(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	b, err := newTestSignerHello(t, priv, testSignerRelease(), testCapabilities())
	require.NoError(t, err)

	replayed := *b
	replayed.HubNonce = []byte("nonce-fedcba9876543210")
	require.ErrorIs(t, replayed.Verify(pub), artifacts.ErrSignatureInvalid)

	fenced := *b
	fenced.SessionGeneration = 6
	require.ErrorIs(t, fenced.Verify(pub), artifacts.ErrSignatureInvalid)

	foreign := *b
	foreign.ProtocolVersion++
	require.ErrorIs(t, foreign.Verify(pub), artifacts.ErrUnsupported)
}

// TestSignerHelloBodyCoversReleaseAndCapabilities: what a signer announces
// about itself cannot be rewritten after signing.
func TestSignerHelloBodyCoversReleaseAndCapabilities(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	b, err := newTestSignerHello(t, priv, testSignerRelease(), testCapabilities())
	require.NoError(t, err)

	tampered := map[string][]support.Capability{
		"capability changed": {support.AccountDKGV1, support.FamilyV1(protocol.FamilyTron)},
		"capability added":   {support.AccountDKGV1, support.FamilyV1(protocol.FamilyEVM), support.TransactionSignV1},
		"capability removed": {support.AccountDKGV1},
		"all removed":        nil,
	}

	for name, capabilities := range tampered {
		changed := *b
		changed.Capabilities = capabilities
		require.ErrorIs(t, changed.Verify(pub), artifacts.ErrSignatureInvalid, name)
	}

	newer := *b
	newer.Release = support.Release{Major: 0, Minor: 10, Patch: 1}
	require.ErrorIs(t, newer.Verify(pub), artifacts.ErrSignatureInvalid)
}

// TestSignerHelloBodyCapabilityListsDoNotCollide: the list is one repeated
// field of length-prefixed elements, so moving a boundary between names, or
// splitting one name into two, changes the bytes.
func TestSignerHelloBodyCapabilityListsDoNotCollide(t *testing.T) {
	t.Parallel()

	lists := [][]support.Capability{
		nil,
		{"a.b.v1"},
		{"a.b.v1", "a.b.v2"},
		{"a.b.v1a.b.v2"},
		{"a.b.v1", "c.d.v1"},
		{"a.b.v1c", ".d.v1"},
	}

	seen := map[string]int{}

	for i, capabilities := range lists {
		b := artifacts.SignerHelloBody{
			Version:           artifacts.SignerHelloBodyVersion,
			ProtocolVersion:   protocol.SignerProtocolV2,
			SignerID:          testUUID(t, 1),
			HubID:             testUUID(t, 2),
			HubNonce:          []byte("nonce"),
			SessionGeneration: 1,
			SentAtUnixMs:      demoCreatedAtUnixMs,
			Release:           testSignerRelease(),
			Capabilities:      capabilities,
			IdentitySignature: nil,
		}

		key := string(b.Canonical())
		prev, dup := seen[key]
		require.False(t, dup, "lists %d and %d encode the same", prev, i)
		seen[key] = i
	}
}

func TestSignerHelloBodyRefusesMalformedAnnouncements(t *testing.T) {
	t.Parallel()

	_, priv := testKeypair(t)

	tooMany := make([]support.Capability, 0, support.MaxCapabilities+1)
	for i := range support.MaxCapabilities + 1 {
		tooMany = append(tooMany, support.Capability(fmt.Sprintf("cap.n%02d.v1", i)))
	}

	refused := map[string][]support.Capability{
		"unsorted":   {support.FamilyV1(protocol.FamilyEVM), support.AccountDKGV1},
		"duplicated": {support.AccountDKGV1, support.AccountDKGV1},
		"too many":   tooMany,
		"malformed":  {"Account.DKG.v1"},
		"empty name": {""},
	}

	for name, capabilities := range refused {
		_, err := newTestSignerHello(t, priv, testSignerRelease(), capabilities)
		require.ErrorIs(t, err, artifacts.ErrInvalid, name)
	}

	_, err := newTestSignerHello(t, priv, support.Release{Major: support.MaxReleaseNumber + 1}, testCapabilities())
	require.ErrorIs(t, err, artifacts.ErrInvalid)
}

func TestHelloBodiesRefuseUnsupportedLayouts(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	signerHello, err := newTestSignerHello(t, priv, testSignerRelease(), testCapabilities())
	require.NoError(t, err)
	signerHello.Version = 1
	require.ErrorIs(t, signerHello.Verify(pub), artifacts.ErrUnsupported)

	hubHello, err := newTestHubHello(t, priv, pub, testStatus())
	require.NoError(t, err)
	hubHello.Version = 1
	require.ErrorIs(t, hubHello.Verify(pub), artifacts.ErrUnsupported)

	signerHello.Version = 3
	require.ErrorIs(t, signerHello.Verify(pub), artifacts.ErrUnsupported)

	hubHello.Version = 3
	require.ErrorIs(t, hubHello.Verify(pub), artifacts.ErrUnsupported)
}

func TestSignerHelloBodyAcceptsMaxCapabilities(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	atLimit := make([]support.Capability, 0, support.MaxCapabilities)
	for i := range support.MaxCapabilities {
		atLimit = append(atLimit, support.Capability(fmt.Sprintf("cap.n%02d.v1", i)))
	}

	hello, err := newTestSignerHello(t, priv, testSignerRelease(), atLimit)
	require.NoError(t, err)
	require.NoError(t, hello.Verify(pub))
}

func TestHelloBodiesRefuseProtocolV1(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	signerHello, err := newTestSignerHello(t, priv, testSignerRelease(), testCapabilities())
	require.NoError(t, err)
	signerHello.ProtocolVersion = protocol.SignerProtocolV1 //nolint:staticcheck // proves the refused protocol is refused
	require.ErrorIs(t, signerHello.Verify(pub), artifacts.ErrUnsupported)

	hubHello, err := newTestHubHello(t, priv, pub, testStatus())
	require.NoError(t, err)
	hubHello.ProtocolVersion = protocol.SignerProtocolV1 //nolint:staticcheck // proves the refused protocol is refused
	require.ErrorIs(t, hubHello.Verify(pub), artifacts.ErrUnsupported)
}

func TestHubHelloBodyRoundTripsAndVerifies(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)
	hubPub, _ := testKeypair(t)

	b, err := newTestHubHello(t, priv, hubPub, testStatus())
	require.NoError(t, err)

	require.Equal(t, uint64(2), artifacts.HubHelloBodyVersion)
	require.Equal(t, artifacts.HubHelloBodyVersion, b.Version)
	require.Equal(t, testHubRelease(), b.HubRelease)
	require.Equal(t, testStatus(), b.Support)
	require.NoError(t, b.Verify(pub))

	misaddressed := *b
	misaddressed.SignerID = testUUID(t, 3)
	require.ErrorIs(t, misaddressed.Verify(pub), artifacts.ErrSignatureInvalid)

	substituted := *b
	substituted.HubIdentityPublicKey = pub
	require.ErrorIs(t, substituted.Verify(pub), artifacts.ErrSignatureInvalid)
}

func TestHubHelloBodyAcceptsSupportedWithoutDeadline(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	b, err := newTestHubHello(t, priv, pub, support.Status{
		State:                support.StateSupported,
		LatestRelease:        testSignerRelease(),
		SupportedUntilUnixMs: 0,
		UpdateRequired:       false,
		Reason:               support.ReasonNone,
		Detail:               "",
	})
	require.NoError(t, err)
	require.NoError(t, b.Verify(pub))
}

// TestHubHelloBodyCoversReleaseAndSupport: what the hub tells the signer
// about its own release and the signer's support cannot be rewritten after
// signing.
func TestHubHelloBodyCoversReleaseAndSupport(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	b, err := newTestHubHello(t, priv, pub, testStatus())
	require.NoError(t, err)

	tampered := map[string]func(*artifacts.HubHelloBody){
		"hub release":     func(c *artifacts.HubHelloBody) { c.HubRelease.Patch++ },
		"state":           func(c *artifacts.HubHelloBody) { c.Support.State = support.StateSupported },
		"latest release":  func(c *artifacts.HubHelloBody) { c.Support.LatestRelease.Minor++ },
		"deadline":        func(c *artifacts.HubHelloBody) { c.Support.SupportedUntilUnixMs++ },
		"update required": func(c *artifacts.HubHelloBody) { c.Support.UpdateRequired = false },
		"reason":          func(c *artifacts.HubHelloBody) { c.Support.Reason = support.ReasonLineExpired },
		"detail":          func(c *artifacts.HubHelloBody) { c.Support.Detail += "." },
	}

	for name, tamper := range tampered {
		changed := *b
		tamper(&changed)
		require.ErrorIs(t, changed.Verify(pub), artifacts.ErrSignatureInvalid, name)
	}
}

func TestHubHelloBodyRefusesMalformedSupport(t *testing.T) {
	t.Parallel()

	pub, priv := testKeypair(t)

	refused := map[string]func(*support.Status){
		"state 0":          func(s *support.Status) { s.State = 0 },
		"state 3":          func(s *support.Status) { s.State = 3 },
		"detail too long":  func(s *support.Status) { s.Detail = strings.Repeat("x", support.MaxDetailBytes+1) },
		"detail not UTF-8": func(s *support.Status) { s.Detail = "fixes \xff" },
		"reason too long": func(s *support.Status) {
			s.Reason = support.Reason(strings.Repeat("x", support.MaxReasonBytes+1))
		},
		"reason not UTF-8":    func(s *support.Status) { s.Reason = support.Reason("patch_\xff") },
		"latest out of range": func(s *support.Status) { s.LatestRelease.Patch = support.MaxReleaseNumber + 1 },
	}

	for name, malform := range refused {
		status := testStatus()
		malform(&status)
		_, err := newTestHubHello(t, priv, pub, status)
		require.ErrorIs(t, err, artifacts.ErrInvalid, name)
	}

	longest := testStatus()
	longest.Detail = strings.Repeat("x", support.MaxDetailBytes)
	longest.Reason = support.Reason(strings.Repeat("x", support.MaxReasonBytes))
	_, err := newTestHubHello(t, priv, pub, longest)
	require.NoError(t, err)

	_, err = artifacts.NewHubHelloBody(
		priv, testUUID(t, 2), testUUID(t, 1), pub, []byte("nonce-fedcba9876543210"), demoCreatedAtUnixMs,
		support.Release{Major: support.MaxReleaseNumber + 1}, testStatus())
	require.ErrorIs(t, err, artifacts.ErrInvalid)
}

// helloVectorFile mirrors testdata/vectors/hello.json.
type helloVectorFile struct {
	Warning     string             `json:"warning"`
	Note        string             `json:"note"`
	SignerHello signerHelloVecBody `json:"signer_hello_body"`
	HubHello    hubHelloVecBody    `json:"hub_hello_body"`
}

type signerHelloVecBody struct {
	Domain            string   `json:"domain"`
	SeedHex           string   `json:"seed_hex"`
	PublicKeyHex      string   `json:"identity_public_key_hex"`
	Version           uint64   `json:"version"`
	ProtocolVersion   uint64   `json:"protocol_version"`
	SignerID          string   `json:"signer_id"`
	HubID             string   `json:"hub_id"`
	HubNonceHex       string   `json:"hub_nonce_hex"`
	SessionGeneration uint64   `json:"session_generation"`
	SentAtUnixMs      int64    `json:"sent_at_unix_ms"`
	Release           string   `json:"release"`
	Capabilities      []string `json:"capabilities"`
	CanonicalHex      string   `json:"canonical_hex"`
	SignatureHex      string   `json:"identity_signature_hex"`
}

type hubHelloVecBody struct {
	Domain                  string `json:"domain"`
	SeedHex                 string `json:"seed_hex"`
	PublicKeyHex            string `json:"identity_public_key_hex"`
	Version                 uint64 `json:"version"`
	ProtocolVersion         uint64 `json:"protocol_version"`
	HubID                   string `json:"hub_id"`
	SignerID                string `json:"signer_id"`
	HubIdentityPublicKeyHex string `json:"hub_identity_public_key_hex"`
	NonceHex                string `json:"nonce_hex"`
	SentAtUnixMs            int64  `json:"sent_at_unix_ms"`
	HubRelease              string `json:"hub_release"`
	State                   uint64 `json:"state"`
	LatestRelease           string `json:"latest_release"`
	SupportedUntilUnixMs    int64  `json:"supported_until_unix_ms"`
	UpdateRequired          bool   `json:"update_required"`
	Reason                  string `json:"reason"`
	Detail                  string `json:"detail"`
	CanonicalHex            string `json:"canonical_hex"`
	SignatureHex            string `json:"identity_signature_hex"`
}

// TestHelloVectorFileHasTwoRecords is the exact-count guard for hello.json.
func TestHelloVectorFileHasTwoRecords(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/hello.json")
	require.NoError(t, err)

	var generic map[string]json.RawMessage

	require.NoError(t, json.Unmarshal(raw, &generic))

	records := 0

	for key := range generic {
		if key == "warning" || key == "note" {
			continue
		}
		records++
	}

	require.Equal(t, 2, records)
}

func TestSignerHelloBodyVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	file := readHelloVector(t)
	rec := file.SignerHello

	require.Equal(t, "VKS_SIGNER_HELLO_V1", rec.Domain)
	require.Equal(t, artifacts.SignerHelloBodyVersion, rec.Version)
	require.Equal(t, uint64(protocol.SignerProtocolV2), rec.ProtocolVersion)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, rec.SeedHex))
	require.Equal(t, rec.PublicKeyHex, hex.EncodeToString(pub))

	capabilities, err := support.NormalizeCapabilities(rec.Capabilities)
	require.NoError(t, err)
	require.Len(t, capabilities, len(rec.Capabilities))
	require.Equal(t, rec.Capabilities, capabilityStrings(capabilities),
		"the vector records its capabilities in canonical order")

	got, err := artifacts.NewSignerHelloBody(
		priv, parseOptionalUUID(t, rec.SignerID), parseOptionalUUID(t, rec.HubID),
		mustDecodeHex(t, rec.HubNonceHex), rec.SessionGeneration, rec.SentAtUnixMs,
		mustParseRelease(t, rec.Release), capabilities)
	require.NoError(t, err)

	require.Equal(t, rec.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, rec.SignatureHex, hex.EncodeToString(got.IdentitySignature))
	require.NoError(t, got.Verify(pub))
}

func TestHubHelloBodyVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	file := readHelloVector(t)
	rec := file.HubHello

	require.Equal(t, "VKS_HUB_HELLO_V1", rec.Domain)
	require.Equal(t, artifacts.HubHelloBodyVersion, rec.Version)
	require.Equal(t, uint64(protocol.SignerProtocolV2), rec.ProtocolVersion)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, rec.SeedHex))
	require.Equal(t, rec.PublicKeyHex, hex.EncodeToString(pub))

	got, err := artifacts.NewHubHelloBody(
		priv, parseOptionalUUID(t, rec.HubID), parseOptionalUUID(t, rec.SignerID),
		mustDecodeHex(t, rec.HubIdentityPublicKeyHex),
		mustDecodeHex(t, rec.NonceHex), rec.SentAtUnixMs,
		mustParseRelease(t, rec.HubRelease), support.Status{
			State:                support.State(rec.State),
			LatestRelease:        mustParseRelease(t, rec.LatestRelease),
			SupportedUntilUnixMs: rec.SupportedUntilUnixMs,
			UpdateRequired:       rec.UpdateRequired,
			Reason:               support.Reason(rec.Reason),
			Detail:               rec.Detail,
		})
	require.NoError(t, err)

	require.Equal(t, rec.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, rec.SignatureHex, hex.EncodeToString(got.IdentitySignature))
	require.NoError(t, got.Verify(pub))
}

func readHelloVector(t *testing.T) helloVectorFile {
	t.Helper()

	raw, err := os.ReadFile("../testdata/vectors/hello.json")
	require.NoError(t, err)

	var file helloVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))

	return file
}

func mustParseRelease(t *testing.T, s string) support.Release {
	t.Helper()

	release, err := support.ParseRelease(s)
	require.NoError(t, err)

	return release
}

func capabilityStrings(capabilities []support.Capability) []string {
	out := make([]string, len(capabilities))
	for i, capability := range capabilities {
		out[i] = string(capability)
	}

	return out
}
