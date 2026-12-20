package main

import (
	"bytes"
	"encoding/hex"
	"fmt"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/support"
)

// The JSON keys only the support vectors carry.
const (
	keyIssuedAtUnixMs         = "issued_at_unix_ms"
	keyLines                  = "lines"
	keyMajor                  = "major"
	keyMinor                  = "minor"
	keyLatestPatch            = "latest_patch"
	keyReleasedAtUnixMs       = "released_at_unix_ms"
	keySupportedUntilUnixMs   = "supported_until_unix_ms"
	keyMinimumPatch           = "minimum_patch"
	keyMinimumPatchFromUnixMs = "minimum_patch_from_unix_ms"
	keyDetail                 = "detail"
	keyHelloNonceHex          = "hello_nonce_hex"
	keyMinimumRelease         = "minimum_release"
	keyReason                 = "reason"
)

// The demo policy: line 0.9 supported until the end of the demo window, and
// the newest line 0.10, whose patch 2 becomes mandatory halfway through it.
// The refusal answers a 0.10.1 signer after that point.
const (
	demoPolicyDay int64 = 24 * 60 * 60 * 1000

	demoPolicyOldDetail    = "0.9 reaches end of support"
	demoPolicyNewDetail    = "0.10.2 fixes a signing bug"
	demoPolicyLatestPatch  = 3
	demoPolicyMinimumPatch = 2
	demoPolicyNewMinor     = 10
	demoPolicyOldMinor     = 9
)

// The demo refusal answers a hello whose nonce is one byte repeated.
const (
	demoRefusalNonceByte byte = 0x5a
	demoRefusalNonceSize int  = 32
)

const (
	noteSupportPolicy = "A hub's signed support policy: the minor lines it accepts, ascending, " +
		"each line one element of a repeated field. Version data is a compatibility " +
		"mechanism, never a source of trust."

	noteSupportRefusal = "A hub's signed refusal of one signer hello. hello_nonce_hex names that " +
		"hello, so the refusal cannot be replayed against another connection attempt; the " +
		"receiver checks it against the nonce it sent."
)

// demoPolicyLines are the two lines of the demo policy.
func demoPolicyLines() []support.PolicyLine {
	return []support.PolicyLine{
		{
			Line:                   support.Line{Major: 0, Minor: demoPolicyOldMinor},
			LatestPatch:            0,
			ReleasedAtUnixMs:       demoCreatedAtUnixMs,
			SupportedUntilUnixMs:   demoExpiresAtUnixMs,
			MinimumPatch:           0,
			MinimumPatchFromUnixMs: 0,
			Detail:                 demoPolicyOldDetail,
		},
		{
			Line:                   support.Line{Major: 0, Minor: demoPolicyNewMinor},
			LatestPatch:            demoPolicyLatestPatch,
			ReleasedAtUnixMs:       demoCreatedAtUnixMs + demoPolicyDay,
			SupportedUntilUnixMs:   0,
			MinimumPatch:           demoPolicyMinimumPatch,
			MinimumPatchFromUnixMs: demoCreatedAtUnixMs + 2*demoPolicyDay,
			Detail:                 demoPolicyNewDetail,
		},
	}
}

// buildSupportPolicyVector produces support_policy.json: the demo hub's
// signed support policy.
func buildSupportPolicyVector() ([]byte, error) {
	pub, priv := seededIdentity(demoHubSeed)

	policy, err := support.NewPolicy(priv, mustParseUUID(demoHubIDString), demoCreatedAtUnixMs, demoPolicyLines())
	if err != nil {
		return nil, fmt.Errorf("support policy: %w", err)
	}

	lines := make([]map[string]any, 0, len(policy.Lines))
	for _, line := range policy.Lines {
		lines = append(lines, map[string]any{
			keyDetail:                 line.Detail,
			keyLatestPatch:            line.LatestPatch,
			keyMajor:                  line.Line.Major,
			keyMinimumPatch:           line.MinimumPatch,
			keyMinimumPatchFromUnixMs: line.MinimumPatchFromUnixMs,
			keyMinor:                  line.Line.Minor,
			keyReleasedAtUnixMs:       line.ReleasedAtUnixMs,
			keySupportedUntilUnixMs:   line.SupportedUntilUnixMs,
		})
	}

	file := map[string]any{
		keyCanonicalHex:         hex.EncodeToString(policy.Canonical()),
		keyDomain:               string(canonical.DomainSupportPolicy),
		keyHubID:                policy.HubID.String(),
		keyIdentityPublicKeyHex: hex.EncodeToString(pub),
		keyIdentitySignatureHex: hex.EncodeToString(policy.IdentitySignature),
		keyIssuedAtUnixMs:       policy.IssuedAtUnixMs,
		keyLines:                lines,
		keyNote:                 noteSupportPolicy,
		keySeedHex:              seededHex(demoHubSeed),
		keyVersion:              policy.Version,
		keyWarning:              warningTestSeed,
	}

	return marshalVector(file)
}

// buildSupportRefusalVector produces support_refusal.json: the demo hub's
// signed refusal of the owner signer's hello under the demo policy.
func buildSupportRefusalVector() ([]byte, error) {
	pub, priv := seededIdentity(demoHubSeed)

	minimum := support.Release{Major: 0, Minor: demoPolicyNewMinor, Patch: demoPolicyMinimumPatch}

	refusal, err := support.NewRefusal(
		priv,
		mustParseUUID(demoHubIDString),
		mustParseUUID(demoOwnerIDString),
		bytes.Repeat([]byte{demoRefusalNonceByte}, demoRefusalNonceSize),
		minimum,
		support.ReasonPatchRequired,
		demoPolicyNewDetail,
		demoCreatedAtUnixMs+2*demoPolicyDay,
	)
	if err != nil {
		return nil, fmt.Errorf("support refusal: %w", err)
	}

	file := map[string]any{
		keyCanonicalHex:         hex.EncodeToString(refusal.Canonical()),
		keyDetail:               refusal.Detail,
		keyDomain:               string(canonical.DomainSupportRefusal),
		keyHelloNonceHex:        hex.EncodeToString(refusal.HelloNonce),
		keyHubID:                refusal.HubID.String(),
		keyIdentityPublicKeyHex: hex.EncodeToString(pub),
		keyIdentitySignatureHex: hex.EncodeToString(refusal.IdentitySignature),
		keyMinimumRelease:       refusal.MinimumRelease.String(),
		keyNote:                 noteSupportRefusal,
		keyReason:               string(refusal.Reason),
		keySeedHex:              seededHex(demoHubSeed),
		keySentAtUnixMs:         refusal.SentAtUnixMs,
		keySignerID:             refusal.SignerID.String(),
		keyVersion:              refusal.Version,
		keyWarning:              warningTestSeed,
	}

	return marshalVector(file)
}
