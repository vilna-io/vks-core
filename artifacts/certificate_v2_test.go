package artifacts_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
)

// certificateV2CheckNames is every check a layout-2 certificate's Verify
// runs, in number order.
func certificateV2CheckNames() []string {
	return []string{
		"vault manifest is valid",
		"vault hash matches vault manifest",
		"account manifest is valid and links to this vault",
		"account manifest hash matches account manifest",
		"DKG stage bindings match certificate",
		"public key is well formed",
		"address derives from public key",
		"every participant attested the DKG result",
		"attestation signatures verify",
		"attestations agree",
		"activation quorums are authorized",
		"every minimal quorum was activation-tested",
		"activation signatures verify against the account public key",
		"every participant accepted the certificate",
		"acceptance signatures verify",
		"lineage is continuous from depth zero to this vault",
		"every lineage version was accepted by all its participants",
		"lineage versions keep seats, seat rule and participant count",
		"new holders are fresh across the lineage",
		"key attestations cover every seat with consistent origins",
	}
}

func checkNames(result artifacts.VerifyResult) []string {
	names := make([]string, len(result.Checks))
	for i, c := range result.Checks {
		names[i] = c.Name
	}

	return names
}

func TestCertificateV2VerifyRunsTwentyChecksInNumberOrder(t *testing.T) {
	t.Parallel()

	result := demoCertificateV2(t).Verify(verifySet())
	failure, failed := result.FirstFailure()
	require.False(t, failed, "check %q failed: %s", failure.Name, failure.Detail)
	require.Len(t, result.Checks, 20)
	require.Equal(t, "acceptance signatures verify", result.Checks[14].Name)
	require.Equal(t, "lineage is continuous from depth zero to this vault", result.Checks[15].Name)
	require.Equal(t, certificateV2CheckNames(), checkNames(result))
}

func TestCertificateV2VerifyDraftRunsEighteenChecks(t *testing.T) {
	t.Parallel()

	draft := demoCertificateV2Draft(t)
	result := draft.VerifyDraft(verifySet())

	failure, failed := result.FirstFailure()
	require.False(t, failed, "check %q failed: %s", failure.Name, failure.Detail)
	require.Len(t, result.Checks, 18)

	names := certificateV2CheckNames()
	require.Equal(t, append(slices.Clone(names[:13]), names[15:]...), checkNames(result))
	require.NotContains(t, checkNames(result), "every participant accepted the certificate")
	require.NotContains(t, checkNames(result), "acceptance signatures verify")

	full := draft.Verify(verifySet())
	require.False(t, checkNamed(t, full, "every participant accepted the certificate").Passed)
}

func TestCertificateV2DKGOverALayout1VaultVerifies(t *testing.T) {
	t.Parallel()

	result := demoCertificateV2OverLayout1(t).Verify(verifySet())
	failure, failed := result.FirstFailure()
	require.False(t, failed, "check %q failed: %s", failure.Name, failure.Detail)
	require.Len(t, result.Checks, 20)
}

// TestCertificateV2VerifiesOverDeeperLineages covers certificates whose
// version is a replacement: over a layout-2 lineage and over one rooted in a
// layout-1 vault, for a new key and for a key carried or restored from an
// earlier certificate.
func TestCertificateV2VerifiesOverDeeperLineages(t *testing.T) {
	t.Parallel()

	previous := demoCertificateV2(t).Hash()

	cases := map[string]func(t *testing.T) certV2Spec{
		"new key, layout-2 lineage": func(t *testing.T) certV2Spec {
			t.Helper()

			return dkgSpec(lineageOf(demoLineage(t, 3)))
		},
		"new key, layout-1 root": func(t *testing.T) certV2Spec {
			t.Helper()

			return dkgSpec(lineageOf(layout1Lineage(t, 2)))
		},
		"carried key": func(t *testing.T) certV2Spec {
			t.Helper()

			return carriedSpec(lineageOf(demoLineage(t, 1)), previous)
		},
		"carried and restored keys": func(t *testing.T) certV2Spec {
			t.Helper()

			spec := carriedSpec(lineageOf(layout1Lineage(t, 1)), previous)
			spec.editAttestation = func(i int, a *artifacts.KeyAttestation) {
				if i == 1 {
					a.Origin = artifacts.KeyOriginRestored
				}
			}

			return spec
		},
	}

	for name, spec := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result := certificateFromSpec(t, spec(t)).Verify(verifySet())
			failure, failed := result.FirstFailure()
			require.False(t, failed, "check %q failed: %s", failure.Name, failure.Detail)
			require.Len(t, result.Checks, 20)
		})
	}
}

func TestCertificateV2DKGOverALayout1VaultRejects(t *testing.T) {
	t.Parallel()

	layout1 := func(t *testing.T) certV2Spec {
		t.Helper()

		return dkgSpec(lineageOf(layout1Lineage(t, 0)))
	}

	cases := map[string]struct {
		spec  func(t *testing.T) certV2Spec
		check string
	}{
		"an attestation names a layout-2 seat instead of the derived one": {
			spec: func(t *testing.T) certV2Spec {
				t.Helper()

				spec := layout1(t)
				spec.editAttestation = func(i int, a *artifacts.KeyAttestation) {
					if i == 0 {
						a.Seat = demoSeat(1)
					}
				}

				return spec
			},
			check: "key attestations cover every seat with consistent origins",
		},
		"the layout-1 root carries the demo acceptances": {
			spec: func(t *testing.T) certV2Spec {
				t.Helper()

				spec := layout1(t)
				spec.lineage.entries[0].Acceptances = acceptAll(t, demoVault(), demoSignerPrivateKeys(t))

				return spec
			},
			check: "lineage is continuous from depth zero to this vault",
		},
		"the certificate embeds the layout-2 vault while the lineage keeps the layout-1 one": {
			spec: func(t *testing.T) certV2Spec {
				t.Helper()

				spec := layout1(t)
				spec.editHeader = func(c *artifacts.AccountCertificate) {
					setCertificateVault(c, demoVaultV2())
				}

				return spec
			},
			check: "lineage is continuous from depth zero to this vault",
		},
		"key epoch 1 without a previous certificate": {
			spec: func(t *testing.T) certV2Spec {
				t.Helper()

				spec := layout1(t)
				spec.keyEpoch = 1

				return spec
			},
			check: "key attestations cover every seat with consistent origins",
		},
		"one attestation carries its key": {
			spec: func(t *testing.T) certV2Spec {
				t.Helper()

				spec := layout1(t)
				spec.editAttestation = func(i int, a *artifacts.KeyAttestation) {
					if i == 1 {
						a.Origin = artifacts.KeyOriginCarried
						a.BaseCertificateHash = demoCertificate(t).Hash()
					}
				}

				return spec
			},
			check: "key attestations cover every seat with consistent origins",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			requireCheckFails(t, certificateFromSpec(t, tc.spec(t)), tc.check)
		})
	}
}

// setCertificateVault makes vault the certificate's version: the embedded
// manifest, its hash, and the account manifest's link to it.
func setCertificateVault(c *artifacts.AccountCertificate, vault artifacts.VaultManifest) {
	c.VaultManifest = vault
	c.VaultHash = vault.Hash()
	c.AccountManifest.VaultHash = c.VaultHash
	c.AccountManifestHash = c.AccountManifest.Hash()
}

// TestCertificateV2AcceptsEqualOwnSharesOnTwoSeats: the two optional seats
// of a 1-of-2 pair hold one secret, so their holders attest the same public
// share. Shares are not required to differ.
func TestCertificateV2AcceptsEqualOwnSharesOnTwoSeats(t *testing.T) {
	t.Parallel()

	spec := dkgSpec(lineageOf(demoLineage(t, 0)))
	spec.editAttestation = func(i int, a *artifacts.KeyAttestation) {
		if i == 2 {
			a.OwnPublicShare = ownShare(t, 3)
		}
	}

	cert := certificateFromSpec(t, spec)
	require.Equal(t, demoLimitsID(), cert.KeyAttestations[1].SignerID)
	require.Equal(t, demoManagerID(), cert.KeyAttestations[2].SignerID)
	require.Equal(t, cert.KeyAttestations[1].OwnPublicShare, cert.KeyAttestations[2].OwnPublicShare)

	result := cert.Verify(verifySet())
	failure, failed := result.FirstFailure()
	require.False(t, failed, "check %q failed: %s", failure.Name, failure.Detail)
}

// TestCertificateV1RejectsFormat2Fields: a layout-1 certificate encodes none
// of the layout-2 fields, so carrying one would leave its hash unchanged.
// Check 1 refuses such a value, and a layout-2 vault manifest inside it.
func TestCertificateV1RejectsFormat2Fields(t *testing.T) {
	t.Parallel()

	layout2 := demoCertificateV2(t)

	cases := map[string]struct {
		mutate     func(c *artifacts.AccountCertificate)
		sameHashV1 bool
	}{
		"lineage": {
			mutate:     func(c *artifacts.AccountCertificate) { c.Lineage = layout2.Lineage },
			sameHashV1: true,
		},
		"key attestations": {
			mutate:     func(c *artifacts.AccountCertificate) { c.KeyAttestations = layout2.KeyAttestations },
			sameHashV1: true,
		},
		"previous certificate hash": {
			mutate:     func(c *artifacts.AccountCertificate) { c.PreviousCertificateHash = layout2.Hash() },
			sameHashV1: true,
		},
		"layout-2 vault manifest": {
			mutate: func(c *artifacts.AccountCertificate) {
				c.VaultManifest = demoVaultV2()
				c.VaultHash = c.VaultManifest.Hash()
			},
			sameHashV1: false,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cert := demoCertificate(t)
			tc.mutate(cert)

			if tc.sameHashV1 {
				require.Equal(t, demoCertificate(t).Hash(), cert.Hash(),
					"a layout-1 certificate does not encode the layout-2 fields")
			}

			requireCheckFails(t, cert, "vault manifest is valid")
		})
	}
}

func TestCertificateV1StillRunsFifteenChecks(t *testing.T) {
	t.Parallel()

	result := demoCertificate(t).Verify(verifySet())
	failure, failed := result.FirstFailure()
	require.False(t, failed, "check %q failed: %s", failure.Name, failure.Detail)
	require.Len(t, result.Checks, 15)
	require.Equal(t, certificateV2CheckNames()[:15], checkNames(result))
	require.Len(t, demoCertificateDraft(t).VerifyDraft(verifySet()).Checks, 13)
}

func TestCertificateV2CanonicalRoundTripsThroughDecodeAndFile(t *testing.T) {
	t.Parallel()

	for name, cert := range map[string]*artifacts.AccountCertificate{
		"layout-2 vault":          demoCertificateV2(t),
		"layout-1 root":           demoCertificateV2OverLayout1(t),
		"deeper lineage, carried": certificateFromSpec(t, carriedSpec(lineageOf(demoLineage(t, 2)), demoVault().Hash())),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := artifacts.DecodeAccountCertificate(cert.Canonical())
			require.NoError(t, err)
			require.Equal(t, cert.Canonical(), got.Canonical())
			require.Equal(t, cert.Hash(), got.Hash())
			require.Equal(t, artifacts.AccountCertificateVersion2, got.Version)
			require.Nil(t, got.Acceptances)
			require.Nil(t, got.DKGAttestations)
			require.True(t, got.VerifyDraft(verifySet()).OK())

			fromFile, err := artifacts.DecodeAccountCertificateFile(cert.EncodeFile())
			require.NoError(t, err)
			require.Equal(t, cert.Canonical(), fromFile.Canonical())
			require.Equal(t, cert.Hash(), fromFile.Hash())
			require.Equal(t, cert.EncodeFile(), fromFile.EncodeFile())

			result := fromFile.Verify(verifySet())
			failure, failed := result.FirstFailure()
			require.False(t, failed, "check %q failed: %s", failure.Name, failure.Detail)
		})
	}
}

// TestCertificateV2DecodeReturnsOwnedCopies: a decoded certificate does not
// change when the caller reuses its buffer.
func TestCertificateV2DecodeReturnsOwnedCopies(t *testing.T) {
	t.Parallel()

	cert := demoCertificateV2(t)
	raw := cert.Canonical()

	got, err := artifacts.DecodeAccountCertificate(raw)
	require.NoError(t, err)

	for i := range raw {
		raw[i] ^= 0xff
	}

	require.Equal(t, cert.Canonical(), got.Canonical())
}

// TestCertificateV2CanonicalCoversEveryLayout2Field: every field the layout
// encodes moves the hash, and the two it does not encode -- the DKG
// attestations of layout 1 and the acceptances -- leave it.
func TestCertificateV2CanonicalCoversEveryLayout2Field(t *testing.T) {
	t.Parallel()

	baseline := demoCertificateV2(t).Hash()

	moves := map[string]func(c *artifacts.AccountCertificate){
		"previous certificate hash": func(c *artifacts.AccountCertificate) { c.PreviousCertificateHash = baseline },
		"lineage":                   func(c *artifacts.AccountCertificate) { c.Lineage[0].Acceptances = nil },
		"key attestation":           func(c *artifacts.AccountCertificate) { c.KeyAttestations[0].CreatedAtUnixMs++ },
		"key attestation signature": func(c *artifacts.AccountCertificate) { c.KeyAttestations[0].IdentitySignature[0] ^= 1 },
		"activation test":           func(c *artifacts.AccountCertificate) { c.ActivationTests = c.ActivationTests[:1] },
		"created_at":                func(c *artifacts.AccountCertificate) { c.CreatedAtUnixMs++ },
	}

	for name, mutate := range moves {
		cert := demoCertificateV2(t)
		mutate(cert)
		require.NotEqual(t, baseline, cert.Hash(), "mutating %s left the hash unchanged", name)
	}

	cert := demoCertificateV2(t)
	cert.DKGAttestations = demoCertificate(t).DKGAttestations
	cert.Acceptances = nil
	require.Equal(t, baseline, cert.Hash())
}

func TestDecodeAccountCertificateV2Rejects(t *testing.T) {
	t.Parallel()

	valid := demoCertificateV2(t).Canonical()

	unsupported := map[string]func(c *artifacts.AccountCertificate){
		"next certificate layout": func(c *artifacts.AccountCertificate) { c.Version = 3 },
		"layout-3 vault manifest": func(c *artifacts.AccountCertificate) { c.VaultManifest.Version = 3 },
		"foreign key attestation layout": func(c *artifacts.AccountCertificate) {
			c.KeyAttestations[0].Version = 2
		},
		"layout-3 lineage manifest": func(c *artifacts.AccountCertificate) { c.Lineage[0].Manifest.Version = 3 },
	}

	for name, mutate := range unsupported {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cert := demoCertificateV2(t)
			mutate(cert)

			_, err := artifacts.DecodeAccountCertificate(cert.Canonical())
			require.ErrorIs(t, err, artifacts.ErrUnsupported)
		})
	}

	invalid := map[string][]byte{
		"truncated":      valid[:len(valid)/2],
		"trailing bytes": append(slices.Clone(valid), 0x00),
		"nil lineage decision": func() []byte {
			cert := demoCertificateV2(t)
			cert.Lineage[0].Acceptances[0].Acceptance = nil

			return cert.Canonical()
		}(),
		"too many lineage versions": func() []byte {
			cert := demoCertificateV2(t)
			for len(cert.Lineage) <= artifacts.MaxLineageLength {
				cert.Lineage = append(cert.Lineage, cert.Lineage[0])
			}

			return cert.Canonical()
		}(),
		"too many key attestations": func() []byte {
			cert := demoCertificateV2(t)
			for len(cert.KeyAttestations) <= accessrule.MaxParticipants {
				cert.KeyAttestations = append(cert.KeyAttestations, cert.KeyAttestations[0])
			}

			return cert.Canonical()
		}(),
	}

	for name, raw := range invalid {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := artifacts.DecodeAccountCertificate(raw)
			require.ErrorIs(t, err, artifacts.ErrInvalid)
		})
	}
}

// TestCertificateV2DecodeKeepsANilKeyAttestation: Canonical writes a nil key
// attestation as an empty pair, the decoder reads it back as nil, and Verify
// reports it by name.
func TestCertificateV2DecodeKeepsANilKeyAttestation(t *testing.T) {
	t.Parallel()

	cert := demoCertificateV2(t)
	cert.KeyAttestations[1] = nil

	got, err := artifacts.DecodeAccountCertificate(cert.Canonical())
	require.NoError(t, err)
	require.Nil(t, got.KeyAttestations[1])
	require.Equal(t, cert.Hash(), got.Hash())

	got.Acceptances = cert.Acceptances
	require.False(t, checkNamed(t, got.Verify(verifySet()), "every participant attested the DKG result").Passed)
}

// TestCertificateV2VerifyNeverPanicsOnNilElements: a nil element in any list
// of a layout-2 certificate, and a missing identity key, are named failing
// checks.
func TestCertificateV2VerifyNeverPanicsOnNilElements(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		mutate func(c *artifacts.AccountCertificate)
		check  string
	}{
		"nil key attestation": {
			mutate: func(c *artifacts.AccountCertificate) { c.KeyAttestations[0] = nil },
			check:  "every participant attested the DKG result",
		},
		"every key attestation nil": {
			mutate: func(c *artifacts.AccountCertificate) { c.KeyAttestations = []*artifacts.KeyAttestation{nil, nil, nil} },
			check:  "attestations agree",
		},
		"nil lineage decision": {
			mutate: func(c *artifacts.AccountCertificate) { c.Lineage[0].Acceptances[1].Acceptance = nil },
			check:  "every lineage version was accepted by all its participants",
		},
		"nil lineage identity key": {
			mutate: func(c *artifacts.AccountCertificate) { c.Lineage[0].Acceptances[1].IdentityPublicKey = nil },
			check:  "every lineage version was accepted by all its participants",
		},
		"empty lineage": {
			mutate: func(c *artifacts.AccountCertificate) { c.Lineage = nil },
			check:  "lineage is continuous from depth zero to this vault",
		},
		"nil key attestation identity key": {
			mutate: func(c *artifacts.AccountCertificate) { c.KeyAttestations[0].IdentityPublicKey = nil },
			check:  "attestation signatures verify",
		},
		"nil activation test": {
			mutate: func(c *artifacts.AccountCertificate) { c.ActivationTests[0] = nil },
			check:  "activation quorums are authorized",
		},
		"nil activation attestation": {
			mutate: func(c *artifacts.AccountCertificate) { c.ActivationTests[0].Attestations[0] = nil },
			check:  "activation quorums are authorized",
		},
		"nil acceptance": {
			mutate: func(c *artifacts.AccountCertificate) { c.Acceptances[0] = nil },
			check:  "every participant accepted the certificate",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cert := demoCertificateV2(t)
			tc.mutate(cert)

			require.NotPanics(t, func() {
				c := checkNamed(t, cert.Verify(verifySet()), tc.check)
				require.False(t, c.Passed)
				require.NotEmpty(t, c.Detail)
				_ = cert.VerifyDraft(verifySet())
				_ = cert.Hash()
				_ = cert.EncodeFile()
			})
		})
	}
}

// certificateV2VectorFile mirrors testdata/vectors/certificate_v2.json.
type certificateV2VectorFile struct {
	Note                    string                        `json:"note"`
	Domain                  string                        `json:"domain"`
	Version                 uint64                        `json:"version"`
	AccountID               string                        `json:"account_id"`
	VaultHash               string                        `json:"vault_hash"`
	AccountManifestHash     string                        `json:"account_manifest_hash"`
	KeyEpoch                uint64                        `json:"key_epoch"`
	DKGAttemptID            string                        `json:"dkg_attempt_id"`
	PublicKeyHex            string                        `json:"public_key_hex"`
	Address                 string                        `json:"address"`
	PreviousCertificateHash string                        `json:"previous_certificate_hash"`
	LineageVaultHashes      []string                      `json:"lineage_vault_hashes"`
	KeyAttestations         []certificateV2VectorHolding  `json:"key_attestations"`
	ActivationTests         []certificateVectorActivation `json:"activation_tests"`
	AcceptanceSigners       []string                      `json:"acceptance_signer_ids"`
	CreatedAtUnixMs         int64                         `json:"created_at_unix_ms"`
	CanonicalHex            string                        `json:"canonical_hex"`
	CertificateHash         string                        `json:"certificate_hash"`
}

type certificateV2VectorHolding struct {
	SignerID          string `json:"signer_id"`
	Seat              string `json:"seat"`
	OwnPublicShareHex string `json:"own_public_share_hex"`
	Origin            string `json:"origin"`
}

func TestCertificateV2VectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/certificate_v2.json")
	require.NoError(t, err)

	var file certificateV2VectorFile

	require.NoError(t, json.Unmarshal(raw, &file))

	cert := demoCertificateV2(t)

	require.Equal(t, string(canonical.DomainAccountCertificate), file.Domain)
	require.Equal(t, cert.Version, file.Version)
	require.Equal(t, cert.AccountID, uuid.MustParse(file.AccountID))
	require.Equal(t, cert.VaultHash, file.VaultHash)
	require.Equal(t, cert.AccountManifestHash, file.AccountManifestHash)
	require.Equal(t, cert.KeyEpoch, file.KeyEpoch)
	require.Equal(t, cert.DKGAttemptID, uuid.MustParse(file.DKGAttemptID))
	require.Equal(t, hex.EncodeToString(cert.PublicKey), file.PublicKeyHex)
	require.Equal(t, cert.Address, file.Address)
	require.Equal(t, cert.PreviousCertificateHash, file.PreviousCertificateHash)
	require.Equal(t, cert.CreatedAtUnixMs, file.CreatedAtUnixMs)

	require.Len(t, file.LineageVaultHashes, len(cert.Lineage))

	for i, entry := range cert.Lineage {
		require.Equal(t, entry.Manifest.Hash(), file.LineageVaultHashes[i])
	}

	require.Len(t, file.KeyAttestations, len(cert.KeyAttestations))

	for i, rec := range file.KeyAttestations {
		a := cert.KeyAttestations[i]
		require.Equal(t, a.SignerID, uuid.MustParse(rec.SignerID))
		require.Equal(t, a.Seat, rec.Seat)
		require.Equal(t, hex.EncodeToString(a.OwnPublicShare), rec.OwnPublicShareHex)
		require.Equal(t, string(a.Origin), rec.Origin)
	}

	require.Len(t, file.ActivationTests, len(cert.ActivationTests))

	for i, rec := range file.ActivationTests {
		require.Equal(t, cert.ActivationTests[i].QuorumSignerIDs, parseIDs(t, rec.QuorumSignerIDs))
		require.Equal(t, cert.ActivationTests[i].ChallengeHash, rec.ChallengeHash)
		require.Equal(t, hex.EncodeToString(cert.ActivationTests[i].Signature), rec.SignatureHex)
	}

	require.Equal(t, signerIDsOfAcceptances(cert), parseIDs(t, file.AcceptanceSigners))
	require.Equal(t, file.CanonicalHex, hex.EncodeToString(cert.Canonical()))
	require.Equal(t, file.CertificateHash, cert.Hash())
	require.True(t, cert.Verify(verifySet()).OK())
}
