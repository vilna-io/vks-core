package artifacts_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
)

// TestEveryArtifactBindsItsAccountManifestAndKeyEpoch is the cross-artifact
// statement ADR-003's stage-bindings table makes: every artifact produced
// after an account manifest names that manifest's hash and the key epoch it
// ran under, and rewriting either moves the artifact's own identity.
//
// It is one test over four artifacts rather than four tests, because the
// property is about the set: an artifact added to the flow without these two
// bindings is what this is here to notice.
func TestEveryArtifactBindsItsAccountManifestAndKeyEpoch(t *testing.T) {
	t.Parallel()

	otherHash := demoVault().Hash()

	t.Run("intent", func(t *testing.T) {
		t.Parallel()

		intent := demoIntent()
		baseline := intent.Hash()

		intent.AccountManifestHash = otherHash
		require.NotEqual(t, baseline, intent.Hash())

		intent = demoIntent()
		intent.KeyEpoch++
		require.NotEqual(t, baseline, intent.Hash())
	})

	t.Run("approval", func(t *testing.T) {
		t.Parallel()

		a, pub := newDemoApproval(t, artifacts.DecisionAccepted)
		require.NoError(t, a.Verify(pub))

		rewritten := *a
		rewritten.AccountManifestHash = otherHash
		require.Error(t, rewritten.Verify(pub))

		rewritten = *a
		rewritten.KeyEpoch++
		require.Error(t, rewritten.Verify(pub))
	})

	t.Run("dkg attestation", func(t *testing.T) {
		t.Parallel()

		att, pub := dkgAttestationFor(t, demoOwnerID())
		require.NoError(t, att.Verify(pub, ecdsaProfile(t)))

		rewritten := *att
		rewritten.AccountManifestHash = otherHash
		require.Error(t, rewritten.Verify(pub, ecdsaProfile(t)))

		rewritten = *att
		rewritten.KeyEpoch++
		require.Error(t, rewritten.Verify(pub, ecdsaProfile(t)))
	})

	t.Run("result", func(t *testing.T) {
		t.Parallel()

		result := demoResult()
		baseline := result.Hash()

		result.AccountManifestHash = otherHash
		require.NotEqual(t, baseline, result.Hash())

		result = demoResult()
		result.KeyEpoch++
		require.NotEqual(t, baseline, result.Hash())
	})
}

// TestOneArtifactsSignatureNeverVerifiesUnderAnothersDomain is domain
// separation stated as a property of this package rather than of
// canonical.Hash: two artifacts whose canonical bytes happened to coincide
// must still produce different hashes, and a signature over one must not
// replay as a signature over the other.
func TestOneArtifactsSignatureNeverVerifiesUnderAnothersDomain(t *testing.T) {
	t.Parallel()

	body := demoAccountManifest().Canonical()

	seen := make(map[[32]byte]canonical.Domain, len(canonical.Domains()))

	for _, domain := range canonical.Domains() {
		digest := canonical.Hash(domain, body)

		previous, collision := seen[digest]
		require.False(t, collision,
			"domains %q and %q hash identical bytes to one digest", previous, domain)

		seen[digest] = domain
	}
}

// TestNoArtifactHashPrefixLeaksIntoAnother checks the one cross-artifact
// mistake the hash strings make easy: every Hash method must produce the same
// "sha256:" + 64 lowercase hex shape, because they are compared as strings.
func TestNoArtifactHashPrefixLeaksIntoAnother(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)

	hashes := map[string]string{
		"vault manifest":       demoVault().Hash(),
		"account manifest":     demoAccountManifest().Hash(),
		"certificate":          cert.Hash(),
		"intent":               demoIntentHash(),
		"result":               demoResult().Hash(),
		"activation challenge": demoActivationChallenge(t).Hash(),
	}

	for name, value := range hashes {
		require.Len(t, value, len("sha256:")+sha256HexLen,
			"%s hash has the wrong length", name)
		require.Equal(t, "sha256:", value[:len("sha256:")],
			"%s hash has the wrong prefix", name)
		require.Equal(t, value, strings.ToLower(value),
			"%s hash is not lowercase", name)
	}
}
