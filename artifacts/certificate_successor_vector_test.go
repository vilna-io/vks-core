package artifacts_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
)

// certificateV2SuccessorVectorFile mirrors
// testdata/vectors/certificate_v2_successor.json.
type certificateV2SuccessorVectorFile struct {
	Note                 string                           `json:"note"`
	Successor            certificateV2SuccessorVectorItem `json:"successor"`
	SuccessorOverLayout1 certificateV2SuccessorVectorItem `json:"successor_over_layout1_root"`
}

type certificateV2SuccessorVectorItem struct {
	Version                 uint64                       `json:"version"`
	KeyEpoch                uint64                       `json:"key_epoch"`
	PreviousCertificateHash string                       `json:"previous_certificate_hash"`
	PredecessorHash         string                       `json:"predecessor_certificate_hash"`
	PredecessorContainerHex string                       `json:"predecessor_container_hex"`
	ContainerHex            string                       `json:"container_hex"`
	CanonicalHex            string                       `json:"canonical_hex"`
	CertificateHash         string                       `json:"certificate_hash"`
	LineageVaultHashes      []string                     `json:"lineage_vault_hashes"`
	KeyAttestations         []certificateV2VectorHolding `json:"key_attestations"`
}

// certificateHashOf reads the certificate_hash a committed vector file
// records at its top level.
func certificateHashOf(t *testing.T, name string) string {
	t.Helper()

	raw, err := os.ReadFile("../testdata/vectors/" + name)
	require.NoError(t, err)

	var file struct {
		CertificateHash string `json:"certificate_hash"`
	}

	require.NoError(t, json.Unmarshal(raw, &file))
	require.NotEmpty(t, file.CertificateHash, name)

	return file.CertificateHash
}

// TestCertificateV2SuccessorVectorFileReproducesTheEncoding decodes both
// certificate files of each record, requires them to encode back to the same
// bytes, to verify, and the successor to pass VerifySuccessor against its
// predecessor, which is the certificate another committed vector records, and
// VerifySuccessorDraft once its acceptances are taken away.
// The records are recorded samples: this test pins their encoding and
// verification, and drift between them and the generator is caught by the
// generated-files check, not here.
func TestCertificateV2SuccessorVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/certificate_v2_successor.json")
	require.NoError(t, err)

	var file certificateV2SuccessorVectorFile

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(&file))

	successorOf := certificateHashOf(t, "certificate_v2.json")
	next := reproduceSuccessorRecord(t, file.Successor, successorOf)
	require.Equal(t, artifacts.VaultManifestVersion2, next.Lineage[0].Manifest.Version)

	layout1Of := certificateHashOf(t, "certificate_file.json")
	overLayout1 := reproduceSuccessorRecord(t, file.SuccessorOverLayout1, layout1Of)

	root := overLayout1.Lineage[0]
	require.Equal(t, artifacts.VaultManifestVersion1, root.Manifest.Version)
	require.Empty(t, root.Acceptances, "a layout-1 root carries no acceptances")

	for _, a := range overLayout1.KeyAttestations {
		require.True(t, strings.HasPrefix(a.Seat, "urn:vks:signer:"), "seat %q is inherited from layout 1", a.Seat)
	}
}

// reproduceSuccessorRecord checks one record and returns its decoded
// successor. predecessorHash is the hash another vector records for the
// predecessor.
func reproduceSuccessorRecord(
	t *testing.T, rec certificateV2SuccessorVectorItem, predecessorHash string,
) *artifacts.AccountCertificate {
	t.Helper()

	prevFile := mustDecodeHex(t, rec.PredecessorContainerHex)
	prev, err := artifacts.DecodeAccountCertificateFile(prevFile)
	require.NoError(t, err)
	require.Equal(t, prevFile, prev.EncodeFile())
	require.Equal(t, predecessorHash, prev.Hash())
	require.Equal(t, rec.PredecessorHash, prev.Hash())

	nextFile := mustDecodeHex(t, rec.ContainerHex)
	next, err := artifacts.DecodeAccountCertificateFile(nextFile)
	require.NoError(t, err)
	require.Equal(t, nextFile, next.EncodeFile())
	require.Equal(t, rec.CanonicalHex, hex.EncodeToString(next.Canonical()))
	require.Equal(t, rec.CertificateHash, next.Hash())

	require.Equal(t, artifacts.AccountCertificateVersion2, next.Version)
	require.Equal(t, rec.Version, next.Version)
	require.Equal(t, rec.KeyEpoch, next.KeyEpoch)
	require.GreaterOrEqual(t, next.KeyEpoch, uint64(1))
	require.Equal(t, prev.Hash(), next.PreviousCertificateHash)
	require.Equal(t, rec.PreviousCertificateHash, next.PreviousCertificateHash)

	require.GreaterOrEqual(t, len(next.Lineage), 2)
	require.Len(t, rec.LineageVaultHashes, len(next.Lineage))

	for i, entry := range next.Lineage {
		require.Equal(t, rec.LineageVaultHashes[i], entry.Manifest.Hash())
	}

	require.Equal(t, artifacts.ChangeReplacement, next.VaultManifest.Change)

	require.Len(t, rec.KeyAttestations, len(next.KeyAttestations))

	carried, restored := 0, 0

	for i, want := range rec.KeyAttestations {
		a := next.KeyAttestations[i]
		require.Equal(t, uuid.MustParse(want.SignerID), a.SignerID)
		require.Equal(t, want.Seat, a.Seat)
		require.Equal(t, want.OwnPublicShareHex, hex.EncodeToString(a.OwnPublicShare))
		require.Equal(t, want.Origin, string(a.Origin))
		require.Equal(t, prev.Hash(), a.BaseCertificateHash)

		if a.Origin == artifacts.KeyOriginCarried {
			carried++
		}

		if a.Origin == artifacts.KeyOriginRestored {
			restored++
		}
	}

	require.Positive(t, carried, "a kept holder carries its share")
	require.Positive(t, restored, "the newcomer's share is restored")

	requireVerifies(t, prev.Verify(verifySet()))
	requireVerifies(t, next.Verify(verifySet()))
	requireSuccessorOK(t, artifacts.VerifySuccessor(prev, next, verifySet()))

	draft := *next
	draft.Acceptances = nil
	requireVerifies(t, artifacts.VerifySuccessorDraft(prev, &draft, verifySet()))

	return next
}

// requireVerifies asserts that every check of result passed.
func requireVerifies(t *testing.T, result artifacts.VerifyResult) {
	t.Helper()

	failure, failed := result.FirstFailure()
	require.False(t, failed, "check %q failed: %s", failure.Name, failure.Detail)
}
