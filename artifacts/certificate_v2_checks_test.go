package artifacts_test

import (
	"maps"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"
)

// The hostile-value tests of a layout-2 certificate: one named test per
// check that differs from layout 1 and per check layout 2 adds, and a table
// for the checks layout 2 shares unchanged. Every hostile certificate is
// built with valid signatures over the hostile value, so no signature check
// masks the check under test. Where requireOnlyCheckFails is used, the check
// under test is the only one that refuses the value.

// demoSpec is the spec of demoCertificateV2.
func demoSpec(t *testing.T) certV2Spec {
	t.Helper()

	return dkgSpec(lineageOf(demoLineage(t, 0)))
}

// withAttestation is spec with edit applied to the attestation of
// participant index only.
func withAttestation(spec certV2Spec, index int, edit func(a *artifacts.KeyAttestation)) certV2Spec {
	spec.editAttestation = func(i int, a *artifacts.KeyAttestation) {
		if i == index {
			edit(a)
		}
	}

	return spec
}

// withAllAttestations is spec with edit applied to every attestation.
func withAllAttestations(spec certV2Spec, edit func(a *artifacts.KeyAttestation)) certV2Spec {
	spec.editAttestation = func(_ int, a *artifacts.KeyAttestation) { edit(a) }

	return spec
}

// reacceptCertificate replaces cert's acceptances with fresh ones over its
// current hash, so a test's edit is not masked by check 15.
func reacceptCertificate(t *testing.T, cert *artifacts.AccountCertificate, keys map[uuid.UUID]identity.PrivateKey) {
	t.Helper()

	cert.Acceptances = acceptCertificate(t, cert, keys)
}

func TestCheck01V2FailsOnALayout3Vault(t *testing.T) {
	t.Parallel()

	spec := demoSpec(t)
	spec.editHeader = func(c *artifacts.AccountCertificate) {
		vault := c.VaultManifest
		vault.Version = 3
		setCertificateVault(c, vault)
	}

	requireCheckFails(t, certificateFromSpec(t, spec), "vault manifest is valid")
}

// TestCheck01V2FailsWhenDKGAttestationsArePresent: layout 2 does not encode
// the layout-1 DKG attestations, so a certificate carrying them would hash
// like one that does not.
func TestCheck01V2FailsWhenDKGAttestationsArePresent(t *testing.T) {
	t.Parallel()

	cert := demoCertificateV2(t)
	hash := cert.Hash()
	cert.DKGAttestations = demoCertificate(t).DKGAttestations
	require.Equal(t, hash, cert.Hash())

	requireOnlyCheckFails(t, cert, "vault manifest is valid")
}

// TestCheck05V2FailsOnAnotherAttemptsKeyAttestation: a genuine attestation
// of the same key from another attempt. Check 10 restates the bindings for
// the first attestation and the agreement of all, so it refuses the value
// too.
func TestCheck05V2FailsOnAnotherAttemptsKeyAttestation(t *testing.T) {
	t.Parallel()

	spec := withAttestation(demoSpec(t), 1, func(a *artifacts.KeyAttestation) { a.AttemptID = testUUID(t, 0xb9) })

	requireCheckFails(t, certificateFromSpec(t, spec), "DKG stage bindings match certificate")
}

// TestCheck05V2FailsWhenEveryAttestationNamesAnotherAccountManifest: all
// attestations agree with each other on a manifest the certificate does not
// embed.
func TestCheck05V2FailsWhenEveryAttestationNamesAnotherAccountManifest(t *testing.T) {
	t.Parallel()

	spec := withAllAttestations(demoSpec(t), func(a *artifacts.KeyAttestation) {
		a.AccountManifestHash = demoAccountManifest().Hash()
	})

	requireCheckFails(t, certificateFromSpec(t, spec), "DKG stage bindings match certificate")
}

func TestCheck08V2FailsOnAMissingKeyAttestation(t *testing.T) {
	t.Parallel()

	lineage := lineageOf(demoLineage(t, 0))
	cert := certificateOverLineage(t, lineage)
	cert.KeyAttestations = cert.KeyAttestations[:2]
	reacceptCertificate(t, cert, lineage.keys)

	requireCheckFails(t, cert, "every participant attested the DKG result")
}

func TestCheck08V2FailsOnADuplicateKeyAttestation(t *testing.T) {
	t.Parallel()

	lineage := lineageOf(demoLineage(t, 0))
	cert := certificateOverLineage(t, lineage)
	cert.KeyAttestations[2] = cert.KeyAttestations[1]
	reacceptCertificate(t, cert, lineage.keys)

	result := cert.Verify(verifySet())
	require.True(t, checkNamed(t, result, "attestation signatures verify").Passed)
	require.True(t, checkNamed(t, result, "attestations agree").Passed)
	requireCheckFails(t, cert, "every participant attested the DKG result")
}

// TestCheck08V2FailsOnAKeyAttestationByANonParticipant: every participant
// attested once, and one more attestation comes from a signer outside the
// vault version. Check 8 refuses the extra signer itself, not only check 9.
func TestCheck08V2FailsOnAKeyAttestationByANonParticipant(t *testing.T) {
	t.Parallel()

	lineage := lineageOf(demoLineage(t, 0))
	cert := certificateOverLineage(t, lineage)

	stranger, strangerKey := newHolder(t, 0x7d)
	extra := *cert.KeyAttestations[0]
	extra.SignerID = stranger.SignerID
	signKeyAttestationWith(t, &extra, strangerKey)

	cert.KeyAttestations = append(cert.KeyAttestations, &extra)
	reacceptCertificate(t, cert, lineage.keys)

	check := checkNamed(t, cert.Verify(verifySet()), "every participant attested the DKG result")
	require.False(t, check.Passed)
	require.Contains(t, check.Detail, "outside the vault's participants")
}

// TestCheck09V2FailsOnAKeySubstitution: the limits holder's attestation,
// activation attestations and acceptance are all signed by a key that is
// not the one its vault version records. Every signature verifies under the
// embedded key; only the fingerprint comparison refuses it.
func TestCheck09V2FailsOnAKeySubstitution(t *testing.T) {
	t.Parallel()

	spec := demoSpec(t)
	_, impostor := keypairFromSeed(t, 0x7e)
	spec.signingKeys = maps.Clone(spec.lineage.keys)
	spec.signingKeys[demoLimitsID()] = impostor

	requireOnlyCheckFails(t, certificateFromSpec(t, spec), "attestation signatures verify")
}

func TestCheck09V2FailsOnAnOffCurveOwnShare(t *testing.T) {
	t.Parallel()

	// x = 0 is not on secp256k1: 7 is not a square modulo its prime.
	spec := withAttestation(demoSpec(t), 0, func(a *artifacts.KeyAttestation) {
		a.OwnPublicShare = append([]byte{0x02}, make([]byte, 32)...)
	})

	cert := certificateFromSpec(t, spec)
	require.ErrorIs(t, cert.KeyAttestations[0].Verify(cert.KeyAttestations[0].IdentityPublicKey, suiteProfile(t)),
		artifacts.ErrInvalid, "the share must be off the curve")
	requireOnlyCheckFails(t, cert, "attestation signatures verify")
}

func TestCheck10V2FailsOnABaseCertificateDisagreement(t *testing.T) {
	t.Parallel()

	previous := demoCertificateV2(t).Hash()
	spec := withAttestation(carriedSpec(lineageOf(demoLineage(t, 1)), previous), 2,
		func(a *artifacts.KeyAttestation) { a.BaseCertificateHash = demoCertificate(t).Hash() })

	requireCheckFails(t, certificateFromSpec(t, spec), "attestations agree")
}

// TestCheck10V2FailsWhenTheAttestedAddressIsNotTheCertificates: every holder
// attests one address, and the certificate records another, self-consistent
// with nothing anybody signed.
func TestCheck10V2FailsWhenTheAttestedAddressIsNotTheCertificates(t *testing.T) {
	t.Parallel()

	spec := withAllAttestations(demoSpec(t), func(a *artifacts.KeyAttestation) {
		a.Address = "0x0101010101010101010101010101010101010101"
	})

	requireOnlyCheckFails(t, certificateFromSpec(t, spec), "attestations agree")
}

// TestCheck11V2FailsOnTheForbiddenSet: {limits, manager} is not authorized,
// and its activation attestations verify under the keys the key
// attestations present.
func TestCheck11V2FailsOnTheForbiddenSet(t *testing.T) {
	t.Parallel()

	lineage := lineageOf(demoLineage(t, 0))
	cert := certificateOverLineage(t, lineage)
	forbidden := []uuid.UUID{demoLimitsID(), demoManagerID()}
	cert.ActivationTests = append(cert.ActivationTests, demoActivationTest(t, cert, lineage.keys, 2, forbidden))
	reacceptCertificate(t, cert, lineage.keys)

	requireOnlyCheckFails(t, cert, "activation quorums are authorized")
}

func TestCheck12V2FailsOnAnUntestedQuorum(t *testing.T) {
	t.Parallel()

	lineage := lineageOf(demoLineage(t, 0))
	cert := certificateOverLineage(t, lineage)
	cert.ActivationTests = cert.ActivationTests[:1]
	reacceptCertificate(t, cert, lineage.keys)

	requireOnlyCheckFails(t, cert, "every minimal quorum was activation-tested")
}

// TestCheck11V2UsesTheKeyAttestationKeys: an activation attestation signed
// by a key other than the one the holder's key attestation presents is
// refused.
func TestCheck11V2UsesTheKeyAttestationKeys(t *testing.T) {
	t.Parallel()

	lineage := lineageOf(demoLineage(t, 0))
	cert := certificateOverLineage(t, lineage)

	_, impostor := keypairFromSeed(t, 0x7e)
	keys := maps.Clone(lineage.keys)
	keys[demoOwnerID()] = impostor
	cert.ActivationTests[0] = demoActivationTest(t, cert, keys, 0, cert.ActivationTests[0].QuorumSignerIDs)
	reacceptCertificate(t, cert, lineage.keys)

	requireOnlyCheckFails(t, cert, "activation quorums are authorized")
}

// TestCheck15V2FailsOnAnAcceptanceOfAnotherCertificate: the owner's genuine
// acceptance of another certificate of the same account, manifest and epoch.
func TestCheck15V2FailsOnAnAcceptanceOfAnotherCertificate(t *testing.T) {
	t.Parallel()

	lineage := lineageOf(demoLineage(t, 0))
	cert := certificateOverLineage(t, lineage)

	other := certificateOverLineage(t, lineage)
	other.CreatedAtUnixMs++
	require.NotEqual(t, cert.Hash(), other.Hash())
	cert.Acceptances[0] = acceptCertificate(t, other, lineage.keys)[0]

	requireOnlyCheckFails(t, cert, "acceptance signatures verify")
}

// TestCheck15V2UsesTheKeyAttestationKeys: an acceptance signed by a key
// other than the one the holder's key attestation presents is refused.
func TestCheck15V2UsesTheKeyAttestationKeys(t *testing.T) {
	t.Parallel()

	lineage := lineageOf(demoLineage(t, 0))
	cert := certificateOverLineage(t, lineage)

	_, impostor := keypairFromSeed(t, 0x7e)
	keys := maps.Clone(lineage.keys)
	keys[demoManagerID()] = impostor
	cert.Acceptances = acceptCertificate(t, cert, keys)

	requireOnlyCheckFails(t, cert, "acceptance signatures verify")
}

// TestCertificateV2SharedChecksRefuse covers the checks layout 2 shares with
// layout 1 unchanged, each on a layout-2 certificate.
func TestCertificateV2SharedChecksRefuse(t *testing.T) {
	t.Parallel()

	otherVault := demoVaultV2()
	otherVault.VaultID = testUUID(t, 0xf1)

	cases := map[string]struct {
		build func(t *testing.T) *artifacts.AccountCertificate
		check string
		only  bool
	}{
		"check 2: the certificate and its account manifest name another vault": {
			build: func(t *testing.T) *artifacts.AccountCertificate {
				t.Helper()

				spec := demoSpec(t)
				spec.editHeader = func(c *artifacts.AccountCertificate) {
					c.VaultHash = otherVault.Hash()
					c.AccountManifest.VaultHash = c.VaultHash
					c.AccountManifestHash = c.AccountManifest.Hash()
				}

				return certificateFromSpec(t, spec)
			},
			check: "vault hash matches vault manifest",
			only:  true,
		},
		"check 3: the account manifest names another vault": {
			build: func(t *testing.T) *artifacts.AccountCertificate {
				t.Helper()

				spec := demoSpec(t)
				spec.editHeader = func(c *artifacts.AccountCertificate) {
					c.AccountManifest.VaultHash = otherVault.Hash()
					c.AccountManifestHash = c.AccountManifest.Hash()
				}

				return certificateFromSpec(t, spec)
			},
			check: "account manifest is valid and links to this vault",
			only:  true,
		},
		"check 4: another account manifest's hash": {
			build: func(t *testing.T) *artifacts.AccountCertificate {
				t.Helper()

				spec := demoSpec(t)
				spec.editHeader = func(c *artifacts.AccountCertificate) {
					c.AccountManifestHash = demoAccountManifest().Hash()
				}

				return certificateFromSpec(t, spec)
			},
			check: "account manifest hash matches account manifest",
			only:  true,
		},
		"check 6: the compressed encoding of the account key": {
			build: func(t *testing.T) *artifacts.AccountCertificate {
				t.Helper()

				cert := demoCertificateV2(t)
				cert.PublicKey = mustDecodeHex(t,
					"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")

				return cert
			},
			check: "public key is well formed",
			only:  false,
		},
		"check 7: an attested address that is not the key's": {
			build: func(t *testing.T) *artifacts.AccountCertificate {
				t.Helper()

				spec := demoSpec(t)
				spec.editHeader = func(c *artifacts.AccountCertificate) {
					c.Address = "0x0101010101010101010101010101010101010101"
				}

				return certificateFromSpec(t, spec)
			},
			check: "address derives from public key",
			only:  true,
		},
		"check 13: a high-S activation signature": {
			build: func(t *testing.T) *artifacts.AccountCertificate {
				t.Helper()

				lineage := lineageOf(demoLineage(t, 0))
				cert := certificateOverLineage(t, lineage)
				digest := challengeDigestOf(t, cert.ActivationTests[0].ChallengeHash)
				cert.ActivationTests[0].Signature = highSSignature(t, digest)
				reacceptCertificate(t, cert, lineage.keys)

				return cert
			},
			check: "activation signatures verify against the account public key",
			only:  true,
		},
		"check 14: a duplicate acceptance": {
			build: func(t *testing.T) *artifacts.AccountCertificate {
				t.Helper()

				cert := demoCertificateV2(t)
				cert.Acceptances[2] = cert.Acceptances[1]

				return cert
			},
			check: "every participant accepted the certificate",
			only:  true,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cert := tc.build(t)
			if tc.only {
				requireOnlyCheckFails(t, cert, tc.check)
			} else {
				requireCheckFails(t, cert, tc.check)
			}
		})
	}
}

// TestCheck16FailsWhenTheLastVersionIsNotTheCertificateVault: the lineage
// is a genuine prefix of the certificate's own, one version short.
func TestCheck16FailsWhenTheLastVersionIsNotTheCertificateVault(t *testing.T) {
	t.Parallel()

	lineage := lineageOf(demoLineage(t, 1))
	cert := certificateOverLineage(t, lineage)
	cert.Lineage = cert.Lineage[:1]
	reacceptCertificate(t, cert, lineage.keys)

	requireOnlyCheckFails(t, cert, "lineage is continuous from depth zero to this vault")
}

func TestCheck16FailsOnALineageGap(t *testing.T) {
	t.Parallel()

	lineage := lineageOf(demoLineage(t, 2))
	cert := certificateOverLineage(t, lineage)
	cert.Lineage = []artifacts.LineageEntry{cert.Lineage[0], cert.Lineage[2]}
	reacceptCertificate(t, cert, lineage.keys)

	requireCheckFails(t, cert, "lineage is continuous from depth zero to this vault")
}

// TestCheck16FailsOnSixtyFiveVersions: the longest lineage with its last
// version repeated. The certificate's version is still the last entry.
func TestCheck16FailsOnSixtyFiveVersions(t *testing.T) {
	t.Parallel()

	lineage := lineageOf(demoLineage(t, artifacts.MaxLineageLength-1))
	cert := certificateOverLineage(t, lineage)
	require.True(t, cert.Verify(verifySet()).OK(), "the longest lineage verifies")

	cert.Lineage = append(cert.Lineage, cert.Lineage[len(cert.Lineage)-1])
	require.Len(t, cert.Lineage, artifacts.MaxLineageLength+1)
	reacceptCertificate(t, cert, lineage.keys)

	requireCheckFails(t, cert, "lineage is continuous from depth zero to this vault")
}

// TestCheck16FailsWhenTheRootIsAReplacement: a lineage that starts at a
// later version, accepted by all its holders, leaves out the history before
// it.
func TestCheck16FailsWhenTheRootIsAReplacement(t *testing.T) {
	t.Parallel()

	entries, keys := demoLineage(t, 1)
	cert := certificateOverLineage(t, lineageOf(entries[1:], keys))

	requireCheckFails(t, cert, "lineage is continuous from depth zero to this vault")
}

func TestCheck16FailsOnALayout1RootWithAcceptances(t *testing.T) {
	t.Parallel()

	lineage := lineageOf(layout1Lineage(t, 1))
	lineage.entries[0].Acceptances = acceptAll(t, demoVault(), demoSignerPrivateKeys(t))

	requireCheckFails(t, certificateOverLineage(t, lineage), "lineage is continuous from depth zero to this vault")
}

func TestCheck17FailsOnAMissingLineageAcceptance(t *testing.T) {
	t.Parallel()

	lineage := lineageOf(demoLineage(t, 1))
	lineage.entries[1].Acceptances = lineage.entries[1].Acceptances[:2]

	requireOnlyCheckFails(
		t,
		certificateOverLineage(t, lineage),
		"every lineage version was accepted by all its participants",
	)
}

// TestCheck17FailsOnAnIdentityKeyThatIsNotTheFingerprint: a decision that
// verifies under the key it carries, which is not the key the version
// records for its signer.
func TestCheck17FailsOnAnIdentityKeyThatIsNotTheFingerprint(t *testing.T) {
	t.Parallel()

	lineage := lineageOf(demoLineage(t, 1))
	_, impostor := keypairFromSeed(t, 0x7e)
	version := lineage.entries[1].Manifest
	signer := lineage.entries[1].Acceptances[0].Acceptance.SignerID
	lineage.entries[1].Acceptances[0] = signedDecision(t, version, signer, impostor, artifacts.DecisionAccepted)

	requireOnlyCheckFails(
		t,
		certificateOverLineage(t, lineage),
		"every lineage version was accepted by all its participants",
	)
}

// TestCheck17FailsOnARejection: a verified rejection is not an acceptance.
func TestCheck17FailsOnARejection(t *testing.T) {
	t.Parallel()

	lineage := lineageOf(demoLineage(t, 1))
	version := lineage.entries[1].Manifest
	signer := lineage.entries[1].Acceptances[2].Acceptance.SignerID
	lineage.entries[1].Acceptances[2] = signedDecision(
		t,
		version,
		signer,
		lineage.keys[signer],
		artifacts.DecisionRejected,
	)

	requireOnlyCheckFails(
		t,
		certificateOverLineage(t, lineage),
		"every lineage version was accepted by all its participants",
	)
}

// TestCheck18FailsWhenNeighboursDifferInSeatRule: the second version raises
// the threshold, and every holder accepted it.
func TestCheck18FailsWhenNeighboursDifferInSeatRule(t *testing.T) {
	t.Parallel()

	entries, keys := demoLineage(t, 1)
	reshaped := entries[1].Manifest
	reshaped.AccessRule.Threshold = 2
	require.NoError(t, reshaped.Validate())

	chain := []artifacts.LineageEntry{
		entries[0], {Manifest: reshaped, Acceptances: acceptAll(t, reshaped, keys)},
	}

	requireOnlyCheckFails(t, certificateOverLineage(t, lineageOf(chain, keys)),
		"lineage versions keep seats, seat rule and participant count")
}

// TestCheck19FailsOnAReturningFormerHolder: a holder removed at depth 1
// returns at depth 3. Every version is accepted by all its holders and
// every neighbouring pair is a valid successor, so freshness across the
// lineage is the only guard.
func TestCheck19FailsOnAReturningFormerHolder(t *testing.T) {
	t.Parallel()

	cert := certificateOverLineage(t, returningHolderChain(t))
	requireCheckFails(t, cert, "new holders are fresh across the lineage")

	result := cert.Verify(verifySet())
	for _, name := range []string{
		"lineage is continuous from depth zero to this vault",
		"every lineage version was accepted by all its participants",
		"lineage versions keep seats, seat rule and participant count",
	} {
		require.True(t, checkNamed(t, result, name).Passed, "%s must pass: freshness is the only guard", name)
	}

	requireOnlyCheckFails(t, cert, "new holders are fresh across the lineage")
	requireOnlyCheckFails(t, certificateOverLineage(t, returningHolderChainOn(t, demoSeat(3))),
		"new holders are fresh across the lineage")
}

// TestCertificateV2LineagePartsWaitForContinuity: the parts after continuity
// judge a lineage only once it holds together, so each reports that instead
// of reading versions that are not valid.
func TestCertificateV2LineagePartsWaitForContinuity(t *testing.T) {
	t.Parallel()

	lineage := lineageOf(demoLineage(t, 1))
	cert := certificateOverLineage(t, lineage)
	cert.Lineage[0].Manifest.AccessRule.Threshold = 4
	reacceptCertificate(t, cert, lineage.keys)

	result := cert.Verify(verifySet())
	require.False(t, checkNamed(t, result, "lineage is continuous from depth zero to this vault").Passed)

	for _, name := range certificateV2CheckNames()[16:19] {
		c := checkNamed(t, result, name)
		require.False(t, c.Passed, name)
		require.Contains(t, c.Detail, "not continuous")
	}
}

func TestCheck20FailsWhenTwoAttestationsClaimOneSeat(t *testing.T) {
	t.Parallel()

	spec := withAttestation(demoSpec(t), 2, func(a *artifacts.KeyAttestation) { a.Seat = demoSeat(2) })

	requireOnlyCheckFails(t, certificateFromSpec(t, spec), "key attestations cover every seat with consistent origins")
}

func TestCheck20FailsWhenTheSeatIsNotTheHoldersSeat(t *testing.T) {
	t.Parallel()

	spec := withAttestation(demoSpec(t), 0, func(a *artifacts.KeyAttestation) { a.Seat = demoSeat(9) })

	requireOnlyCheckFails(t, certificateFromSpec(t, spec), "key attestations cover every seat with consistent origins")
}

// TestCheck20FailsWhenTheHoldersSwapSeats: each attestation names a seat of
// the version, every seat is covered once, and two holders name each
// other's.
func TestCheck20FailsWhenTheHoldersSwapSeats(t *testing.T) {
	t.Parallel()

	spec := demoSpec(t)
	spec.editAttestation = func(i int, a *artifacts.KeyAttestation) {
		switch i {
		case 1:
			a.Seat = demoSeat(3)
		case 2:
			a.Seat = demoSeat(2)
		default:
		}
	}

	requireOnlyCheckFails(t, certificateFromSpec(t, spec), "key attestations cover every seat with consistent origins")
}

func TestCheck20FailsOnDKGWithAPreviousCertificate(t *testing.T) {
	t.Parallel()

	spec := carriedSpec(lineageOf(demoLineage(t, 1)), demoCertificateV2(t).Hash())
	spec.origin = artifacts.KeyOriginDKG

	requireOnlyCheckFails(t, certificateFromSpec(t, spec), "key attestations cover every seat with consistent origins")
}

func TestCheck20FailsOnCarriedWithoutAPreviousCertificate(t *testing.T) {
	t.Parallel()

	spec := withAllAttestations(demoSpec(t), func(a *artifacts.KeyAttestation) {
		a.Origin = artifacts.KeyOriginCarried
		a.BaseCertificateHash = demoCertificate(t).Hash()
	})

	requireOnlyCheckFails(t, certificateFromSpec(t, spec), "key attestations cover every seat with consistent origins")
}

func TestCheck20FailsWhenABaseIsNotThePreviousCertificate(t *testing.T) {
	t.Parallel()

	spec := withAllAttestations(carriedSpec(lineageOf(demoLineage(t, 1)), demoCertificateV2(t).Hash()),
		func(a *artifacts.KeyAttestation) { a.BaseCertificateHash = demoCertificate(t).Hash() })

	requireOnlyCheckFails(t, certificateFromSpec(t, spec), "key attestations cover every seat with consistent origins")
}

func TestCheck20FailsOnKeyEpochZeroWithAPreviousCertificate(t *testing.T) {
	t.Parallel()

	spec := carriedSpec(lineageOf(demoLineage(t, 1)), demoCertificateV2(t).Hash())
	spec.keyEpoch = 0

	requireOnlyCheckFails(t, certificateFromSpec(t, spec), "key attestations cover every seat with consistent origins")
}

func TestCheck20FailsOnKeyEpochOneWithoutAPreviousCertificate(t *testing.T) {
	t.Parallel()

	spec := demoSpec(t)
	spec.keyEpoch = 1

	requireOnlyCheckFails(t, certificateFromSpec(t, spec), "key attestations cover every seat with consistent origins")
}

// TestCheck20FailsOnAMalformedPreviousCertificateHash: the previous
// certificate is named in a shape no Hash produces, and every attestation
// names it alike.
func TestCheck20FailsOnAMalformedPreviousCertificateHash(t *testing.T) {
	t.Parallel()

	previous := demoCertificateV2(t).Hash()
	malformed := "SHA256:" + previous[len("sha256:"):]
	spec := carriedSpec(lineageOf(demoLineage(t, 1)), malformed)

	cert := certificateFromSpec(t, spec)
	requireCheckFails(t, cert, "key attestations cover every seat with consistent origins")
	require.True(t, slices.ContainsFunc(cert.Verify(verifySet()).Checks, func(c artifacts.Check) bool {
		return c.Name == "attestation signatures verify" && !c.Passed
	}), "an attestation naming a malformed base does not verify either")
}
