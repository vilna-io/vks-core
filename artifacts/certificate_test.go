package artifacts_test

import (
	"encoding/hex"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"
)

// activationNonceFor returns the fixed 32-byte nonce of activation test i,
// so the two tests of the demo certificate answer two different challenges.
// A certificate whose activation tests shared one challenge is what check 11
// refuses.
func activationNonceFor(i int) []byte {
	nonce := make([]byte, 32)
	for j := range nonce {
		nonce[j] = byte(i*100 + j + 1)
	}

	return nonce
}

// activationAttemptFor returns the activation attempt id of activation test
// i: distinct per test, and distinct from the certificate's DKG attempt id.
func activationAttemptFor(t *testing.T, i int) uuid.UUID {
	t.Helper()

	id := demoActivationAttemptID()
	id[15] = byte(0xb2 + i)

	return id
}

// demoCertificate builds a complete, valid AccountCertificate for the demo
// vault and account: three DKG attestations, one activation test per minimal
// quorum, and three acceptances over the finished certificate's own hash.
//
// Everything in it is deterministic -- seeded identity keys, the generator
// point as the account key, fixed ids and timestamps -- so the same builder
// produces the fixture the vector file records.
func demoCertificate(t *testing.T) *artifacts.AccountCertificate {
	t.Helper()

	cert := demoCertificateDraft(t)
	cert.Acceptances = demoAcceptances(t, cert)

	return cert
}

// demoCertificateDraft is demoCertificate without its acceptances: exactly
// what VerifyDraft is for, and what a signer sees when it is asked to sign an
// acceptance over the certificate's hash.
func demoCertificateDraft(t *testing.T) *artifacts.AccountCertificate {
	t.Helper()

	vault := demoVault()
	account := demoAccountManifest()
	privs := demoSignerPrivateKeys(t)

	cert := &artifacts.AccountCertificate{
		Version:             artifacts.AccountCertificateVersion1,
		AccountID:           demoAccountID(),
		VaultManifest:       vault,
		VaultHash:           vault.Hash(),
		AccountManifest:     account,
		AccountManifestHash: account.Hash(),
		KeyEpoch:            account.KeyEpoch,
		DKGAttemptID:        demoAttemptID(),
		PublicKey:           freshAccountPub(t),
		Address:             demoAddress,
		DKGAttestations:     nil,
		ActivationTests:     nil,
		Acceptances:         nil,
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
	}

	for _, participant := range vault.Participants {
		att, err := artifacts.NewDKGAttestation(privs[participant.SignerID], artifacts.DKGAttestation{
			AccountID:           cert.AccountID,
			AccountManifestHash: cert.AccountManifestHash,
			KeyEpoch:            cert.KeyEpoch,
			AttemptID:           cert.DKGAttemptID,
			PublicKey:           freshAccountPub(t),
			Address:             cert.Address,
			SignerID:            participant.SignerID,
			CreatedAtUnixMs:     demoCreatedAtUnixMs,
		})
		require.NoError(t, err)

		cert.DKGAttestations = append(cert.DKGAttestations, att)
	}

	quorums, err := vault.AccessRule.MinimalQuorums()
	require.NoError(t, err)
	require.Len(t, quorums, 2, "the demo access rule admits exactly two minimal quorums")

	for i, quorum := range quorums {
		cert.ActivationTests = append(cert.ActivationTests, demoActivationTest(t, cert, privs, i, quorum))
	}

	return cert
}

// demoActivationTest builds one activation test: a fresh challenge, the
// quorum's real signature over its digest, and one attestation per member.
func demoActivationTest(
	t *testing.T,
	cert *artifacts.AccountCertificate,
	privs map[uuid.UUID]identity.PrivateKey,
	index int,
	quorum []uuid.UUID,
) *artifacts.ActivationTest {
	t.Helper()

	attemptID := activationAttemptFor(t, index)

	challenge := artifacts.ActivationChallenge{
		Version:             artifacts.ActivationChallengeVersion,
		AccountID:           cert.AccountID,
		AccountManifestHash: cert.AccountManifestHash,
		KeyEpoch:            cert.KeyEpoch,
		AttemptID:           attemptID,
		PublicKey:           freshAccountPub(t),
		Nonce:               activationNonceFor(index),
	}

	test := &artifacts.ActivationTest{
		QuorumSignerIDs: quorum,
		ChallengeHash:   challenge.Hash(),
		Signature:       signAccountDigest(t, challenge.Digest()),
		Attestations:    nil,
	}

	for _, signerID := range quorum {
		att, err := artifacts.NewActivationAttestation(privs[signerID], artifacts.ActivationAttestation{
			SignerID:            signerID,
			AccountID:           cert.AccountID,
			AccountManifestHash: cert.AccountManifestHash,
			KeyEpoch:            cert.KeyEpoch,
			AttemptID:           attemptID,
			ChallengeHash:       test.ChallengeHash,
			QuorumSignerIDs:     quorum,
			CreatedAtUnixMs:     demoCreatedAtUnixMs,
		})
		require.NoError(t, err)

		test.Attestations = append(test.Attestations, att)
	}

	return test
}

// demoAcceptances signs one acceptance per vault participant over cert's own
// hash -- the two-round form: the hash exists before any acceptance does.
func demoAcceptances(t *testing.T, cert *artifacts.AccountCertificate) []*artifacts.CertificateAcceptance {
	t.Helper()

	privs := demoSignerPrivateKeys(t)
	certHash := cert.Hash()

	acceptances := make([]*artifacts.CertificateAcceptance, 0, len(cert.VaultManifest.Participants))

	for _, participant := range cert.VaultManifest.Participants {
		acc, err := artifacts.NewCertificateAcceptance(
			privs[participant.SignerID], artifacts.CertificateAcceptance{
				SignerID:            participant.SignerID,
				AccountID:           cert.AccountID,
				AccountManifestHash: cert.AccountManifestHash,
				KeyEpoch:            cert.KeyEpoch,
				CertificateHash:     certHash,
				CreatedAtUnixMs:     demoCreatedAtUnixMs,
			})
		require.NoError(t, err)

		acceptances = append(acceptances, acc)
	}

	return acceptances
}

// checkNamed returns the check the result recorded under name, failing the
// test if no check by that name ran. Naming the check rather than counting
// failures is what makes each hostile-value test below a statement about one
// guarantee instead of about the certificate in general.
func checkNamed(t *testing.T, result artifacts.VerifyResult, name string) artifacts.Check {
	t.Helper()

	for _, c := range result.Checks {
		if c.Name == name {
			return c
		}
	}

	require.FailNowf(t, "no such check", "Verify ran no check named %q", name)

	return artifacts.Check{}
}

func TestCertificateVerifyAcceptsTheDemoCertificate(t *testing.T) {
	t.Parallel()

	result := demoCertificate(t).Verify(verifySet())

	failure, failed := result.FirstFailure()
	require.False(t, failed, "check %q failed: %s", failure.Name, failure.Detail)
	require.True(t, result.OK())
	require.Len(t, result.Checks, 15)
}

func TestCertificateVerifyDraftRunsThirteenChecksAndPassesWithoutAcceptances(t *testing.T) {
	t.Parallel()

	draft := demoCertificateDraft(t)
	result := draft.VerifyDraft(verifySet())

	failure, failed := result.FirstFailure()
	require.False(t, failed, "check %q failed: %s", failure.Name, failure.Detail)
	require.Len(t, result.Checks, 13)

	// The same draft fails the full Verify, and by the completeness check
	// alone: check 15 walks the acceptances that are present, and an empty
	// list has no signature to refuse. That is the same split checks 8 and 10
	// already use -- completeness and agreement are separate guarantees, and
	// a check that answered both would report one failure for two causes.
	full := draft.Verify(verifySet())
	require.False(t, full.OK())
	require.False(t, checkNamed(t, full, "every participant accepted the certificate").Passed)
	require.True(t, checkNamed(t, full, "acceptance signatures verify").Passed,
		"no acceptance is present, so there is no acceptance signature to refuse")

	for _, c := range full.Checks[:13] {
		require.True(t, c.Passed, "draft check %q failed under Verify: %s", c.Name, c.Detail)
	}
}

// The certificate hash must exist before any acceptance is signed; including
// acceptances in it would create a circular dependency.
func TestCertificateHashDoesNotDependOnAcceptances(t *testing.T) {
	t.Parallel()

	draft := demoCertificateDraft(t)
	before := draft.Hash()

	draft.Acceptances = demoAcceptances(t, draft)
	require.Equal(t, before, draft.Hash())

	draft.Acceptances = draft.Acceptances[:1]
	require.Equal(t, before, draft.Hash())
}

func TestVerifyResultZeroValueIsNotOK(t *testing.T) {
	t.Parallel()

	require.False(t, artifacts.VerifyResult{}.OK(),
		"an empty check list must not be indistinguishable from fifteen passes")
}

func TestCertificateCanonicalIsStableAndHashCoversTheDraft(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)
	baseline := hex.EncodeToString(cert.Canonical())

	require.Equal(t, baseline, hex.EncodeToString(demoCertificate(t).Canonical()),
		"the fixture is not deterministic")

	cases := map[string]func(c *artifacts.AccountCertificate){
		"account id":            func(c *artifacts.AccountCertificate) { c.AccountID = testUUID(t, 0xa9) },
		"vault manifest":        func(c *artifacts.AccountCertificate) { c.VaultManifest.ExpiresAtUnixMs++ },
		"account manifest":      func(c *artifacts.AccountCertificate) { c.AccountManifest.KeyEpoch++ },
		"vault hash":            func(c *artifacts.AccountCertificate) { c.VaultHash = demoAccountManifest().Hash() },
		"account manifest hash": func(c *artifacts.AccountCertificate) { c.AccountManifestHash = demoVault().Hash() },
		"key epoch":             func(c *artifacts.AccountCertificate) { c.KeyEpoch++ },
		"dkg attempt id":        func(c *artifacts.AccountCertificate) { c.DKGAttemptID = testUUID(t, 0xb8) },
		"public key":            func(c *artifacts.AccountCertificate) { c.PublicKey[10] ^= 0xff },
		"address":               func(c *artifacts.AccountCertificate) { c.Address = demoAddress + "0" },
		"attestation":           func(c *artifacts.AccountCertificate) { c.DKGAttestations = c.DKGAttestations[:2] },
		"activation test":       func(c *artifacts.AccountCertificate) { c.ActivationTests[0].ChallengeHash += "0" },
		"created_at":            func(c *artifacts.AccountCertificate) { c.CreatedAtUnixMs++ },
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cert := demoCertificate(t)
			mutate(cert)

			require.NotEqual(t, baseline, hex.EncodeToString(cert.Canonical()),
				"mutating %s left the certificate's canonical bytes unchanged", name)
		})
	}
}
