package artifacts_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
)

// TestDecodeAccountCertificateIsByteExact states the invariant that holds for
// every certificate, canonical order or not: what comes back encodes to the
// same bytes, so an acceptance signed over the original still verifies
// against it.
func TestDecodeAccountCertificateIsByteExact(t *testing.T) {
	t.Parallel()

	want := demoCertificate(t)

	got, err := artifacts.DecodeAccountCertificate(want.Canonical())
	require.NoError(t, err)

	require.Equal(t, hex.EncodeToString(want.Canonical()), hex.EncodeToString(got.Canonical()))
	require.Equal(t, want.Hash(), got.Hash())
	require.Nil(t, got.Acceptances,
		"Canonical excludes acceptances, so a decode of it cannot produce any")

	got.Acceptances = want.Acceptances
	require.True(t, got.Verify(verifySet()).OK())
}

// TestDecodeAccountCertificateWithoutAcceptancesFailsOnlyCompleteness: a
// certificate decoded from Canonical alone is a draft, and says so by name --
// through the completeness check, not the signature one, which has no
// acceptance present to refuse.
func TestDecodeAccountCertificateWithoutAcceptancesFailsOnlyCompleteness(t *testing.T) {
	t.Parallel()

	got, err := artifacts.DecodeAccountCertificate(demoCertificate(t).Canonical())
	require.NoError(t, err)

	result := got.Verify(verifySet())
	require.False(t, result.OK())

	failed := 0

	for _, c := range result.Checks {
		if !c.Passed {
			failed++
		}
	}

	require.Equal(t, 1, failed)
	require.False(t, checkNamed(t, result, "every participant accepted the certificate").Passed)
	require.True(t, checkNamed(t, result, "acceptance signatures verify").Passed)
	require.True(t, got.VerifyDraft(verifySet()).OK())
}

func TestDecodeAccountCertificateRejects(t *testing.T) {
	t.Parallel()

	valid := demoCertificate(t).Canonical()

	t.Run("foreign certificate version", func(t *testing.T) {
		t.Parallel()

		// Layout 2 is supported; the next layout is not.
		foreign := demoCertificate(t)
		foreign.Version = 3

		_, err := artifacts.DecodeAccountCertificate(foreign.Canonical())
		require.ErrorIs(t, err, artifacts.ErrUnsupported)
	})

	t.Run("foreign nested vault manifest version", func(t *testing.T) {
		t.Parallel()

		foreign := demoCertificate(t)
		foreign.VaultManifest.Version = 3

		_, err := artifacts.DecodeAccountCertificate(foreign.Canonical())
		require.ErrorIs(t, err, artifacts.ErrUnsupported)
	})

	t.Run("layout-2 nested vault manifest", func(t *testing.T) {
		t.Parallel()

		foreign := demoCertificate(t)
		foreign.VaultManifest = demoVaultV2()
		require.Equal(t, uint64(2), foreign.VaultManifest.Version)
		foreign.VaultHash = foreign.VaultManifest.Hash()

		_, err := artifacts.DecodeAccountCertificate(foreign.Canonical())
		require.ErrorIs(t, err, artifacts.ErrUnsupported)
	})

	t.Run("foreign nested account manifest version", func(t *testing.T) {
		t.Parallel()

		foreign := demoCertificate(t)
		foreign.AccountManifest.Version = 2

		_, err := artifacts.DecodeAccountCertificate(foreign.Canonical())
		require.ErrorIs(t, err, artifacts.ErrUnsupported)
	})

	t.Run("foreign nested attestation version", func(t *testing.T) {
		t.Parallel()

		foreign := demoCertificate(t)
		foreign.DKGAttestations[0].Version = 2

		_, err := artifacts.DecodeAccountCertificate(foreign.Canonical())
		require.ErrorIs(t, err, artifacts.ErrUnsupported)
	})

	t.Run("truncated", func(t *testing.T) {
		t.Parallel()

		_, err := artifacts.DecodeAccountCertificate(valid[:len(valid)/2])
		require.ErrorIs(t, err, artifacts.ErrInvalid)
	})

	t.Run("trailing bytes", func(t *testing.T) {
		t.Parallel()

		_, err := artifacts.DecodeAccountCertificate(append(append([]byte(nil), valid...), 0x00))
		require.ErrorIs(t, err, artifacts.ErrInvalid)
	})

	t.Run("empty", func(t *testing.T) {
		t.Parallel()

		_, err := artifacts.DecodeAccountCertificate(nil)
		require.ErrorIs(t, err, artifacts.ErrInvalid)
	})
}

// TestDecodeCertificateAcceptanceRoundTrips covers the standalone decoder the
// relay frame needs.
func TestDecodeCertificateAcceptanceRoundTrips(t *testing.T) {
	t.Parallel()

	cert := demoCertificateDraft(t)
	want := demoAcceptances(t, cert)[0]

	got, err := artifacts.DecodeCertificateAcceptance(want.Canonical())
	require.NoError(t, err)
	require.Nil(t, got.IdentitySignature)

	got.IdentitySignature = want.IdentitySignature
	require.Equal(t, want, got)

	pub, _ := keypairFromSeed(t, demoOwnerSeed)
	require.NoError(t, got.Verify(pub))
}

func TestDecodeCertificateAcceptanceRejectsAForeignVersion(t *testing.T) {
	t.Parallel()

	acc := demoAcceptances(t, demoCertificateDraft(t))[0]
	acc.Version = 2

	_, err := artifacts.DecodeCertificateAcceptance(acc.Canonical())
	require.ErrorIs(t, err, artifacts.ErrUnsupported)
}

// certificateVectorFile mirrors testdata/vectors/certificate.json. It records
// the certificate's own summary fields plus the exact canonical bytes and
// hash, and names the nested artifacts by the values that identify them --
// the manifests have vector files of their own, so restating their contents
// here would be a second place for one fixture to drift.
type certificateVectorFile struct {
	Note                string                        `json:"note"`
	Domain              string                        `json:"domain"`
	Version             uint64                        `json:"version"`
	AccountID           string                        `json:"account_id"`
	VaultHash           string                        `json:"vault_hash"`
	AccountManifestHash string                        `json:"account_manifest_hash"`
	KeyEpoch            uint64                        `json:"key_epoch"`
	DKGAttemptID        string                        `json:"dkg_attempt_id"`
	PublicKeyHex        string                        `json:"public_key_hex"`
	Address             string                        `json:"address"`
	CreatedAtUnixMs     int64                         `json:"created_at_unix_ms"`
	AttestationSigners  []string                      `json:"dkg_attestation_signer_ids"`
	ActivationTests     []certificateVectorActivation `json:"activation_tests"`
	AcceptanceSigners   []string                      `json:"acceptance_signer_ids"`
	CanonicalHex        string                        `json:"canonical_hex"`
	CertificateHash     string                        `json:"certificate_hash"`
}

type certificateVectorActivation struct {
	QuorumSignerIDs []string `json:"quorum_signer_ids"`
	ChallengeHash   string   `json:"challenge_hash"`
	SignatureHex    string   `json:"signature_hex"`
}

// TestCertificateVectorFileReproducesTheEncoding rebuilds the demo
// certificate from this package's own deterministic fixture and checks every
// value the vector records against it -- field by field first, so a mismatch
// says which field moved, and only then the whole canonical byte string.
func TestCertificateVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/certificate.json")
	require.NoError(t, err)

	var file certificateVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))

	cert := demoCertificate(t)

	require.Equal(t, "VKS_ACCOUNT_CERTIFICATE_V1", file.Domain)
	require.Equal(t, cert.Version, file.Version)
	require.Equal(t, cert.AccountID, uuid.MustParse(file.AccountID))
	require.Equal(t, cert.VaultHash, file.VaultHash)
	require.Equal(t, cert.AccountManifestHash, file.AccountManifestHash)
	require.Equal(t, cert.KeyEpoch, file.KeyEpoch)
	require.Equal(t, cert.DKGAttemptID, uuid.MustParse(file.DKGAttemptID))
	require.Equal(t, hex.EncodeToString(cert.PublicKey), file.PublicKeyHex)
	require.Equal(t, cert.Address, file.Address)
	require.Equal(t, cert.CreatedAtUnixMs, file.CreatedAtUnixMs)

	require.Equal(t, signerIDsOfAttestations(cert), parseIDs(t, file.AttestationSigners))
	require.Equal(t, signerIDsOfAcceptances(cert), parseIDs(t, file.AcceptanceSigners))

	require.Len(t, file.ActivationTests, len(cert.ActivationTests))

	for i, rec := range file.ActivationTests {
		require.Equal(t, cert.ActivationTests[i].QuorumSignerIDs, parseIDs(t, rec.QuorumSignerIDs))
		require.Equal(t, cert.ActivationTests[i].ChallengeHash, rec.ChallengeHash)
		require.Equal(t, hex.EncodeToString(cert.ActivationTests[i].Signature), rec.SignatureHex)
	}

	require.Equal(t, file.CanonicalHex, hex.EncodeToString(cert.Canonical()))
	require.Equal(t, file.CertificateHash, cert.Hash())
	require.True(t, cert.Verify(verifySet()).OK())
}

func signerIDsOfAttestations(c *artifacts.AccountCertificate) []uuid.UUID {
	ids := make([]uuid.UUID, len(c.DKGAttestations))
	for i, a := range c.DKGAttestations {
		ids[i] = a.SignerID
	}

	return ids
}

func signerIDsOfAcceptances(c *artifacts.AccountCertificate) []uuid.UUID {
	ids := make([]uuid.UUID, len(c.Acceptances))
	for i, a := range c.Acceptances {
		ids[i] = a.SignerID
	}

	return ids
}

// certificateAcceptanceVectorFile mirrors
// testdata/vectors/certificate_acceptance.json.
type certificateAcceptanceVectorFile struct {
	Warning      string                   `json:"warning"`
	Note         string                   `json:"note"`
	Domain       string                   `json:"domain"`
	SeedHex      string                   `json:"seed_hex"`
	PublicKeyHex string                   `json:"identity_public_key_hex"`
	Acceptance   certificateVecAcceptance `json:"acceptance"`
	CanonicalHex string                   `json:"canonical_hex"`
	SignatureHex string                   `json:"identity_signature_hex"`
}

type certificateVecAcceptance struct {
	Version             uint64 `json:"version"`
	SignerID            string `json:"signer_id"`
	AccountID           string `json:"account_id"`
	AccountManifestHash string `json:"account_manifest_hash"`
	KeyEpoch            uint64 `json:"key_epoch"`
	CertificateHash     string `json:"certificate_hash"`
	CreatedAtUnixMs     int64  `json:"created_at_unix_ms"`
}

func TestCertificateAcceptanceVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/certificate_acceptance.json")
	require.NoError(t, err)

	var file certificateAcceptanceVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))
	require.Equal(t, "VKS_CERTIFICATE_ACCEPTANCE_V1", file.Domain)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, file.SeedHex))
	require.Equal(t, file.PublicKeyHex, hex.EncodeToString(pub))

	got, err := artifacts.NewCertificateAcceptance(priv, artifacts.CertificateAcceptance{
		SignerID:            uuid.MustParse(file.Acceptance.SignerID),
		AccountID:           uuid.MustParse(file.Acceptance.AccountID),
		AccountManifestHash: file.Acceptance.AccountManifestHash,
		KeyEpoch:            file.Acceptance.KeyEpoch,
		CertificateHash:     file.Acceptance.CertificateHash,
		CreatedAtUnixMs:     file.Acceptance.CreatedAtUnixMs,
	})
	require.NoError(t, err)

	require.Equal(t, artifacts.CertificateAcceptanceVersion, file.Acceptance.Version)
	require.Equal(t, file.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, file.SignatureHex, hex.EncodeToString(got.IdentitySignature))
	require.NoError(t, got.Verify(pub))
	require.Equal(t, demoCertificate(t).Hash(), file.Acceptance.CertificateHash,
		"the vector accepts a certificate no other fixture in this package describes")
}
