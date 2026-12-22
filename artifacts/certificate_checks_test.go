package artifacts_test

import (
	"testing"

	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"
)

// requireCheckFails is the shape every hostile-value test below takes: the
// mutated certificate must fail, and the named check must be the one that
// says so.
func requireCheckFails(t *testing.T, cert *artifacts.AccountCertificate, name string) {
	t.Helper()

	result := cert.Verify(verifySet())
	require.False(t, result.OK(), "a hostile value passed Verify")

	c := checkNamed(t, result, name)
	require.False(t, c.Passed, "check %q passed on a hostile value", name)
	require.NotEmpty(t, c.Detail, "check %q failed without saying why", name)
}

// The fifteen hostile-value tests. Each one substitutes a value a hostile hub
// could plausibly put in a certificate -- never a deleted field -- and
// requires the check that owns the guarantee to be the one that refuses it.

func TestCheck01VaultManifestValidFailsOnAVaultRuleNobodyCanSatisfy(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)
	// A rule demanding four of two optional signers: structurally a rule, and
	// one that authorises nothing.
	cert.VaultManifest.AccessRule.Threshold = 4

	requireCheckFails(t, cert, "vault manifest is valid")
}

// TestCheck01VaultManifestValidFailsOnALayout2Vault keeps a layout-1
// certificate from carrying a vault manifest of the other layout, even one
// valid in its own right and correctly hashed.
func TestCheck01VaultManifestValidFailsOnALayout2Vault(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)
	cert.VaultManifest = demoVaultV2()
	require.NoError(t, cert.VaultManifest.Validate())
	cert.VaultHash = cert.VaultManifest.Hash()

	requireCheckFails(t, cert, "vault manifest is valid")
}

func TestCheck02VaultHashMatchesFailsOnAnotherVaultsHash(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)

	other := demoVault()
	other.VaultID = testUUID(t, 0xf1)
	cert.VaultHash = other.Hash()

	requireCheckFails(t, cert, "vault hash matches vault manifest")
}

// TestCheck03AccountManifestValidAndLinkedFailsOnAnotherVaultsHash is the
// attack the check exists for: an account manifest authorised by a roster the
// certificate does not carry. The certificate's own VaultHash is left alone,
// so check 2 still passes and only this check notices.
func TestCheck03AccountManifestValidAndLinkedFailsOnAnotherVaultsHash(t *testing.T) {
	t.Parallel()

	other := demoVault()
	other.VaultID = testUUID(t, 0xf2)

	cert := demoCertificate(t)
	cert.AccountManifest.VaultHash = other.Hash()

	requireCheckFails(t, cert, "account manifest is valid and links to this vault")
	require.True(t, checkNamed(t, cert.Verify(verifySet()), "vault hash matches vault manifest").Passed,
		"the certificate's own vault hash was untouched, so check 2 must still pass")
}

func TestCheck04AccountManifestHashMatchesFailsOnAnotherAccountsHash(t *testing.T) {
	t.Parallel()

	other := demoAccountManifest()
	other.AccountID = testUUID(t, 0xa2)

	cert := demoCertificate(t)
	cert.AccountManifestHash = other.Hash()

	requireCheckFails(t, cert, "account manifest hash matches account manifest")
}

// TestCheck05StageBindingsFailsOnAnAttestationFromAnotherAttempt: a genuine,
// correctly signed attestation, produced under a different DKG attempt.
func TestCheck05StageBindingsFailsOnAnotherAttemptsAttestation(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)
	privs := demoSignerPrivateKeys(t)

	foreign, err := artifacts.NewDKGAttestation(privs[demoLimitsID()], artifacts.DKGAttestation{
		AccountID:           cert.AccountID,
		AccountManifestHash: cert.AccountManifestHash,
		KeyEpoch:            cert.KeyEpoch,
		AttemptID:           testUUID(t, 0xb9),
		PublicKey:           freshAccountPub(t),
		Address:             cert.Address,
		SignerID:            demoLimitsID(),
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
	})
	require.NoError(t, err)

	cert.DKGAttestations[1] = foreign

	requireCheckFails(t, cert, "DKG stage bindings match certificate")
}

// TestCheck06PublicKeyWellFormedFailsOnACompressedKeyOfTheSamePoint: the same
// point, in the encoding an account's key is never stored in. Two encodings
// of one key would give one account two certificate hashes.
func TestCheck06PublicKeyWellFormedFailsOnACompressedKeyOfTheSamePoint(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)
	cert.PublicKey = mustDecodeHex(t,
		"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")

	requireCheckFails(t, cert, "public key is well formed")
}

// TestCheck07AddressDerivesFromPublicKeyFailsOnAnotherAccountsAddress: an
// address of exactly the right shape, belonging to a different key.
func TestCheck07AddressDerivesFromPublicKeyFailsOnAnotherAccountsAddress(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)
	cert.Address = "0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF"

	requireCheckFails(t, cert, "address derives from public key")
}

// TestCheck07AddressDerivesFromPublicKeyFailsOnAnotherFormat is the second
// hostile value for the same check: the address is genuine for one format,
// and the manifest names another. It is the fork D5 exists to close -- one
// account, one format, one address.
func TestCheck07AddressDerivesFromPublicKeyFailsOnAnotherFormat(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)
	cert.AccountManifest.AddressFormat = protocol.AddressFormatTron
	cert.AccountManifestHash = cert.AccountManifest.Hash()

	requireCheckFails(t, cert, "address derives from public key")
}

// TestCheck08EveryParticipantAttestedFailsOnAnOutsidersAttestation: three
// attestations, all correctly signed, but one of them from a signer the vault
// never named -- so the count still matches and only the set comparison
// notices.
func TestCheck08EveryParticipantAttestedFailsOnAnOutsidersAttestation(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)

	outsiderID := testUUID(t, 0x0f)
	_, outsiderPriv := keypairFromSeed(t, 0x21)

	foreign, err := artifacts.NewDKGAttestation(outsiderPriv, artifacts.DKGAttestation{
		AccountID:           cert.AccountID,
		AccountManifestHash: cert.AccountManifestHash,
		KeyEpoch:            cert.KeyEpoch,
		AttemptID:           cert.DKGAttemptID,
		PublicKey:           freshAccountPub(t),
		Address:             cert.Address,
		SignerID:            outsiderID,
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
	})
	require.NoError(t, err)

	cert.DKGAttestations[2] = foreign

	requireCheckFails(t, cert, "every participant attested the DKG result")
}

// TestCheck08EveryParticipantAttestedFailsOnADuplicateAttestation is the
// hostile value the set comparison alone let through: one signer's genuine
// attestation, present twice, alongside everyone else's. Every signature is
// valid, every participant is covered, and the SET of signer ids still equals
// the roster -- so a check that only compared sets passed it while the list it
// compared misrepresented who attested.
//
// The duplicate is added before the acceptances are signed, so the hash they
// stand over is this certificate's own and check 15 has nothing to say: the
// only thing wrong with this certificate is the multiplicity.
func TestCheck08EveryParticipantAttestedFailsOnADuplicateAttestation(t *testing.T) {
	t.Parallel()

	cert := demoCertificateDraft(t)
	cert.DKGAttestations = append(cert.DKGAttestations, cert.DKGAttestations[0])
	cert.Acceptances = demoAcceptances(t, cert)

	require.True(t, checkNamed(t, cert.Verify(verifySet()), "attestation signatures verify").Passed,
		"the duplicated attestation is genuine, which is what makes this the interesting case")
	require.True(t, checkNamed(t, cert.Verify(verifySet()), "acceptance signatures verify").Passed,
		"the acceptances stand over this certificate's own hash")

	requireCheckFails(t, cert, "every participant attested the DKG result")
}

// TestCheck09AttestationSignaturesVerifyFailsOnAKeySubstitution: an
// attestation genuinely signed by a key the vault does not name. The
// signature verifies under the key it carries -- which is exactly why the
// fingerprint comparison has to exist.
func TestCheck09AttestationSignaturesVerifyFailsOnAKeySubstitution(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)

	_, foreignPriv := keypairFromSeed(t, 0x22)

	substituted, err := artifacts.NewDKGAttestation(foreignPriv, artifacts.DKGAttestation{
		AccountID:           cert.AccountID,
		AccountManifestHash: cert.AccountManifestHash,
		KeyEpoch:            cert.KeyEpoch,
		AttemptID:           cert.DKGAttemptID,
		PublicKey:           freshAccountPub(t),
		Address:             cert.Address,
		SignerID:            demoOwnerID(),
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
	})
	require.NoError(t, err)
	require.NoError(t, substituted.Verify(substituted.IdentityPublicKey, ecdsaProfile(t)),
		"the substituted attestation is genuinely signed by the key it carries")

	cert.DKGAttestations[0] = substituted

	requireCheckFails(t, cert, "attestation signatures verify")
}

// TestCheck10AttestationsAgreeFailsOnASelfConsistentKeyAndAddressSwap is the
// attack checks 7 and 13 cannot see: swap the certificate's public key AND
// its address for another key's genuine pair. Both are the attacker's own
// claims, so the derivation still matches; only the comparison against what
// a participant actually signed catches it.
func TestCheck10AttestationsAgreeFailsOnASelfConsistentKeyAndAddressSwap(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)

	// Public key 2G, and the address it really derives to.
	cert.PublicKey = mustDecodeHex(t,
		"04c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"+
			"1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a")
	cert.Address = "0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF"

	result := cert.Verify(verifySet())
	require.True(t, checkNamed(t, result, "public key is well formed").Passed)
	require.True(t, checkNamed(t, result, "address derives from public key").Passed,
		"the swapped pair is self-consistent, which is what makes this the interesting case")

	requireCheckFails(t, cert, "attestations agree")
}

// TestCheck11ActivationQuorumsAuthorizedFailsOnTheForbiddenSet is the whole
// point of the project: {limits, manager} is not an authorised quorum, and a
// certificate presenting it as one is refused.
func TestCheck11ActivationQuorumsAuthorizedFailsOnTheForbiddenSet(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)
	privs := demoSignerPrivateKeys(t)

	forbidden := []uuid.UUID{demoLimitsID(), demoManagerID()}
	cert.ActivationTests[0].QuorumSignerIDs = forbidden

	for i, signerID := range forbidden {
		att, err := artifacts.NewActivationAttestation(privs[signerID], artifacts.ActivationAttestation{
			SignerID:            signerID,
			AccountID:           cert.AccountID,
			AccountManifestHash: cert.AccountManifestHash,
			KeyEpoch:            cert.KeyEpoch,
			AttemptID:           activationAttemptFor(t, 0),
			ChallengeHash:       cert.ActivationTests[0].ChallengeHash,
			QuorumSignerIDs:     forbidden,
			CreatedAtUnixMs:     demoCreatedAtUnixMs,
		})
		require.NoError(t, err)

		cert.ActivationTests[0].Attestations[i] = att
	}

	requireCheckFails(t, cert, "activation quorums are authorized")
}

// TestCheck12EveryMinimalQuorumTestedFailsOnOneQuorumTestedTwice: two
// activation tests, both entirely valid, both for the same quorum -- so the
// count still matches and the other minimal quorum was never tested.
func TestCheck12EveryMinimalQuorumTestedFailsOnOneQuorumTestedTwice(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)
	privs := demoSignerPrivateKeys(t)

	first := cert.ActivationTests[0].QuorumSignerIDs
	cert.ActivationTests[1] = demoActivationTest(t, cert, privs, 1, first)

	requireCheckFails(t, cert, "every minimal quorum was activation-tested")
	require.True(t, checkNamed(t, cert.Verify(verifySet()), "activation quorums are authorized").Passed,
		"both tests are authorised; only coverage is missing")
}

// TestCheck13ActivationSignaturesVerifyFailsOnAHighSSignature: the same
// signature, malleated. ECDSA malleability means every signature has such a
// twin, and accepting both would give one signed statement two encodings.
func TestCheck13ActivationSignaturesVerifyFailsOnAHighSSignature(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)

	digest := challengeDigestOf(t, cert.ActivationTests[0].ChallengeHash)
	cert.ActivationTests[0].Signature = highSSignature(t, digest)

	requireCheckFails(t, cert, "activation signatures verify against the account public key")
}

// TestCheck13ActivationSignaturesVerifyFailsOnAnotherChallengesSignature is
// the second hostile value: a real, low-S signature by the real account key,
// over a challenge this test does not name.
func TestCheck13ActivationSignaturesVerifyFailsOnAnotherChallengesSignature(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)

	other := demoActivationChallenge(t)
	other.Nonce[0] ^= 0xff
	cert.ActivationTests[0].Signature = signAccountDigest(t, other.Digest())

	requireCheckFails(t, cert, "activation signatures verify against the account public key")
}

// TestCheck14EveryParticipantAcceptedFailsOnAnOutsidersAcceptance: three
// acceptances, all genuine, but one from a signer the vault never named.
func TestCheck14EveryParticipantAcceptedFailsOnAnOutsidersAcceptance(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)

	_, outsiderPriv := keypairFromSeed(t, 0x21)

	foreign, err := artifacts.NewCertificateAcceptance(outsiderPriv, artifacts.CertificateAcceptance{
		SignerID:            testUUID(t, 0x0f),
		AccountID:           cert.AccountID,
		AccountManifestHash: cert.AccountManifestHash,
		KeyEpoch:            cert.KeyEpoch,
		CertificateHash:     cert.Hash(),
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
	})
	require.NoError(t, err)

	cert.Acceptances[2] = foreign

	requireCheckFails(t, cert, "every participant accepted the certificate")
}

// TestCheck14EveryParticipantAcceptedFailsOnADuplicateAcceptance is check 8's
// twin, and cleaner still: Canonical excludes Acceptances, so appending one
// does not move the hash they were signed over. Every acceptance verifies,
// every participant is covered, and only the count is wrong.
func TestCheck14EveryParticipantAcceptedFailsOnADuplicateAcceptance(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)
	before := cert.Hash()

	cert.Acceptances = append(cert.Acceptances, cert.Acceptances[1])
	require.Equal(t, before, cert.Hash(),
		"appending an acceptance must not move the hash acceptances are signed over")
	require.True(t, checkNamed(t, cert.Verify(verifySet()), "acceptance signatures verify").Passed,
		"the duplicated acceptance is genuine, which is what makes this the interesting case")

	requireCheckFails(t, cert, "every participant accepted the certificate")
}

// TestCheck15AcceptanceSignaturesVerifyFailsOnAnAcceptanceOfAnotherCertificate
// is the hostile value the hash comparison exists for: an acceptance that is
// genuinely signed, by the right signer, over a certificate that differs from
// this one. A signature check alone would pass it, because the signature
// stands over the acceptance's own recorded hash.
func TestCheck15AcceptanceSignaturesVerifyFailsOnAnAcceptanceOfAnotherCertificate(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)

	other := demoCertificateDraft(t)
	other.CreatedAtUnixMs++

	privs := demoSignerPrivateKeys(t)

	stale, err := artifacts.NewCertificateAcceptance(
		privs[demoOwnerID()], artifacts.CertificateAcceptance{
			SignerID:            demoOwnerID(),
			AccountID:           cert.AccountID,
			AccountManifestHash: cert.AccountManifestHash,
			KeyEpoch:            cert.KeyEpoch,
			CertificateHash:     other.Hash(),
			CreatedAtUnixMs:     demoCreatedAtUnixMs,
		})
	require.NoError(t, err)
	require.NotEqual(t, cert.Hash(), other.Hash())

	pub, _ := keypairFromSeed(t, demoOwnerSeed)
	require.NoError(t, stale.Verify(pub),
		"the stale acceptance is genuinely signed, which is what makes this the interesting case")

	cert.Acceptances[0] = stale

	requireCheckFails(t, cert, "acceptance signatures verify")
}

// challengeDigestOf turns a recorded ChallengeHash back into the digest it
// names, so a test can sign the same digest a different way.
func challengeDigestOf(t *testing.T, hash string) [32]byte {
	t.Helper()

	require.Len(t, hash, len("sha256:")+sha256HexLen)

	raw := mustDecodeHex(t, hash[len("sha256:"):])

	var digest [32]byte

	copy(digest[:], raw)

	return digest
}

// highSSignature produces the malleated twin of a genuine signature over
// digest: the same r, with s replaced by n - s. It is a mathematically valid
// ECDSA signature for the same key and digest, and the one Verify refuses.
func highSSignature(t *testing.T, digest [32]byte) []byte {
	t.Helper()

	for i := range 32 {
		sig := dcrecdsa.Sign(accountPrivateKey(t), digest[:])

		negated := sig.S()
		negated.Negate()

		if negated.IsOverHalfOrder() {
			r := sig.R()

			return toDER(t, dcrecdsa.NewSignature(&r, &negated))
		}

		// Signing is deterministic per (key, digest) in dcrd, so a low-S
		// result whose negation is also low would loop forever; it cannot
		// happen -- exactly one of s and n-s is over half the order -- and
		// this bound is here so a change in that fact fails loudly.
		_ = i
	}

	require.FailNow(t, "could not produce a high-S twin")

	return nil
}

// TestCertificateVerifyNeverPanicsOnNilElements: a certificate deserialised
// from adversarial input may carry nil elements in any of its four lists, and
// every one of them must come back as a named failing check.
func TestCertificateVerifyNeverPanicsOnNilElements(t *testing.T) {
	t.Parallel()

	cases := map[string]func(c *artifacts.AccountCertificate){
		"nil DKG attestation": func(c *artifacts.AccountCertificate) { c.DKGAttestations[0] = nil },
		"nil activation test": func(c *artifacts.AccountCertificate) { c.ActivationTests[0] = nil },
		"nil activation attestation": func(c *artifacts.AccountCertificate) {
			c.ActivationTests[0].Attestations[0] = nil
		},
		"nil acceptance": func(c *artifacts.AccountCertificate) { c.Acceptances[0] = nil },
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cert := demoCertificate(t)
			mutate(cert)

			require.NotPanics(t, func() {
				result := cert.Verify(verifySet())
				require.False(t, result.OK())

				failure, failed := result.FirstFailure()
				require.True(t, failed)
				require.NotEmpty(t, failure.Detail)
			})

			// Canonical must stay total on the same value.
			require.NotPanics(t, func() { _ = cert.Hash() })
		})
	}
}

// TestCheckSevenFailsWhenTheFamilyIsAbsentFromTheSet states what the check
// does about a family the caller's set does not carry: it fails, loudly,
// rather than treating "nothing to derive with" as "nothing to check".
func TestCheckSevenFailsWhenTheFamilyIsAbsentFromTheSet(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)

	c := checkNamed(t, cert.Verify(setOf()), "address derives from public key")
	require.False(t, c.Passed)
	require.Contains(t, c.Detail, "absent")
}

// TestCheckSevenPassesWithAFakeFamilyThatDerivesTheCertificateAddress: a
// family in the set that derives exactly the recorded address passes the
// check, whatever its internals do -- the check's contract is the comparison,
// not any particular family.
func TestCheckSevenPassesWithAFakeFamilyThatDerivesTheCertificateAddress(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)

	set := setOf(setEntry{protocol.FamilyEVM, derivingStub{address: cert.Address}})

	c := checkNamed(t, cert.Verify(set), "address derives from public key")
	require.True(t, c.Passed, "a family deriving the recorded address must pass check 7: %s", c.Detail)
}

// TestCheckSevenFailsWhenTheDerivedAddressDiffers: a family whose derivation
// disagrees with the recorded address fails the check -- the substitution a
// hostile hub is after, caught at the one comparison the check owns.
func TestCheckSevenFailsWhenTheDerivedAddressDiffers(t *testing.T) {
	t.Parallel()

	cert := demoCertificate(t)

	set := setOf(setEntry{
		protocol.FamilyEVM,
		derivingStub{address: "0x0101010101010101010101010101010101010101"},
	})

	c := checkNamed(t, cert.Verify(set), "address derives from public key")
	require.False(t, c.Passed)
	require.Contains(t, c.Detail, "does not match the address derived from the public key")
}
