// Package vectors_test owns exactly one cross-cutting guarantee: that
// testdata/vectors/ carries a fixed vector for every artifact type THIS
// module produces, and nothing else. Each vector's own reproduction is
// already proven inside the package that owns that artifact -- for example
// canonical.TestVectorFileReproducesTheEncoding or
// artifacts.TestCertificateVectorFileReproducesTheEncoding -- this file
// checks the inventory those tests draw from, not their content.
//
// evm_address.json and evm_signing_hash.json moved to
// chain/evm/testdata/vectors/ when chain/evm became a separate, downstream
// Go module: this module no longer produces those two artifact types
// itself, so they are deliberately absent from wantArtifacts below rather
// than duplicated.
// chain/evm keeps no inventory list of its own: its four vector files
// (evm_address, evm_signing_hash, view and erc20_calldata) are the ones its
// own vectors_gen_test.go names, and that test rebuilds each from the
// package's constructors and refuses anything but a byte-for-byte match
// with the committed file. chain/tron and chain/bitcoin hold their own the
// same way.
//
// This package cannot live under testdata/: the Go tool ignores every
// directory named testdata, so a test placed there would never build or run.
//
// The vector directory itself is generated, never hand-edited: gen/ rebuilds
// all thirty-one files from the same constructors and literals the owning
// packages' reproduction tests use, and mise's verify task refuses a dirty
// diff after regeneration.
//
//go:generate go run ./gen -out ../testdata/vectors

package vectors_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// vectorsDir is testdata/vectors/ as seen from this package's own
// directory, one level below the module root.
const vectorsDir = "../testdata/vectors"

// wantArtifacts is the full list of vks-core artifact types that must carry
// a fixed vector under testdata/vectors/. Adding an artifact type without
// adding its name here, and a matching file, is exactly the gap this test
// exists to catch -- the root README's rule is that an artifact without a
// vector counts as unwritten.
func wantArtifacts() []string {
	return []string{
		"canonical", "identity", "accessrule", "keyprofile", "secp256k1", "envelope",
		"vault_manifest", "vault_manifest_v2", "vault_acceptance", "account_manifest",
		"attestation", "key_attestation", "activation_challenge",
		"certificate", "certificate_v2", "certificate_v2_successor", "certificate_acceptance", "certificate_file",
		"tx_intent", "transaction_approval", "transaction_result",
		"audit_event", "hello", "enrollment_challenge",
		"support_policy", "support_refusal", "recovery_key",
		"share_backup", "backup_attestation", "share_restore_part", "share_restore_attestation",
	}
}

// TestEveryArtifactHasAVector checks that every name wantArtifacts lists has
// a matching testdata/vectors/<name>.json file. Deleting a vector file, or
// adding a new artifact type without one, fails this test by name.
func TestEveryArtifactHasAVector(t *testing.T) {
	t.Parallel()

	for _, name := range wantArtifacts() {
		_, err := os.Stat(filepath.Join(vectorsDir, name+".json"))
		require.NoError(t, err,
			"no fixed vector for %s: an artifact without a vector is unwritten", name)
	}
}

// TestNoVectorFileIsUnlisted is the reverse of TestEveryArtifactHasAVector:
// every *.json file actually present under testdata/vectors/ must be named
// by wantArtifacts. The forward check only ever complains about a missing
// file for a known name -- it has nothing to say about a present file for a
// name nobody listed. Without this check, a new artifact's vector could be
// dropped into testdata/vectors/ and never wired into this summary: the
// file would sit there, unreferenced by wantArtifacts, and this test would
// still report full coverage. That is the same shape of hole
// canonical_test.go's exact-count vector-case guard closes for a single
// file's cases -- here it is closed for the directory's file list.
func TestNoVectorFileIsUnlisted(t *testing.T) {
	t.Parallel()

	entries, err := os.ReadDir(vectorsDir)
	require.NoError(t, err,
		"reading %s: %v", vectorsDir, err)

	known := make(map[string]bool, len(wantArtifacts()))
	for _, name := range wantArtifacts() {
		known[name] = true
	}

	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}

		name := strings.TrimSuffix(entry.Name(), ".json")
		require.True(t, known[name],
			"%s/%s is not named in wantArtifacts: either it is a stray file, "+
				"or a new artifact type's vector was added without wiring it into the "+
				"cross-artifact check", vectorsDir, entry.Name())
	}
}
