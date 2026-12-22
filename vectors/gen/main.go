// Package main regenerates this module's golden vectors under
// testdata/vectors/.
//
// Every file is rebuilt from the same public constructors and input literals
// the owning package's own reproduction test uses, so regenerating the
// directory must leave `git diff testdata/vectors` empty: a changed file
// means either a deliberate change to a vector's inputs -- regenerate and
// commit both together -- or a defect here. The committed files are never
// edited by hand; when the bytes differ, this generator is what gets fixed.
//
// The generator is wired from vectors/vectors_test.go:
//
//	//go:generate go run ./gen -out ../testdata/vectors
//
// It covers exactly the thirty-one root files vectors_test.go inventories. The
// family modules carry their own vectors under their own testdata trees, and
// the root cannot import the families (see artifacts/evm_stub_test.go), so
// their regeneration belongs to their own modules, not here.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

// vectorFile is one output file: its name under the output directory and the
// exact bytes to write.
type vectorFile struct {
	name    string
	content []byte
}

func main() {
	out := flag.String("out", "../testdata/vectors", "directory the vector files are written to")
	flag.Parse()

	files, err := buildAll()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "vectors/gen: %v\n", err)
		os.Exit(1)
	}

	for _, file := range files {
		path := filepath.Join(*out, file.name)

		// Fixture generation writes public files with their committed permissions.
		//nolint:forbidigo,gosec // G306
		writeErr := os.WriteFile(path, file.content, 0o644)
		if writeErr != nil {
			_, _ = fmt.Fprintf(os.Stderr, "vectors/gen: writing %s: %v\n", path, writeErr)
			os.Exit(1)
		}
	}
}

// buildAll runs every producer and pairs its output with the file name it
// owns. The list is the generator's own inventory: thirty-one producers, one per
// committed file, no more and no fewer.
func buildAll() ([]vectorFile, error) {
	producers := []struct {
		name  string
		build func() ([]byte, error)
	}{
		{"accessrule.json", buildAccessruleVector},
		{"account_manifest.json", buildAccountManifestVector},
		{"activation_challenge.json", buildActivationChallengeVector},
		{"attestation.json", buildAttestationVector},
		{"audit_event.json", buildAuditVector},
		{"backup_attestation.json", buildBackupAttestationVector},
		{"canonical.json", buildCanonicalVector},
		{"certificate.json", buildCertificateVector},
		{"certificate_acceptance.json", buildCertificateAcceptanceVector},
		{"certificate_file.json", buildCertificateFileVector},
		{"certificate_v2.json", buildCertificateV2Vector},
		{"certificate_v2_successor.json", buildCertificateV2SuccessorVector},
		{"envelope.json", buildEnvelopeVector},
		{"enrollment_challenge.json", buildEnrollmentVector},
		{"hello.json", buildHelloVector},
		{"identity.json", buildIdentityVector},
		{"key_attestation.json", buildKeyAttestationVector},
		{"keyprofile.json", buildKeyprofileVector},
		{"recovery_key.json", buildRecoveryKeyVector},
		{"secp256k1.json", buildSecp256k1Vector},
		{"share_backup.json", buildShareBackupVector},
		{"share_restore_attestation.json", buildShareRestoreAttestationVector},
		{"share_restore_part.json", buildShareRestorePartVector},
		{"support_policy.json", buildSupportPolicyVector},
		{"support_refusal.json", buildSupportRefusalVector},
		{"transaction_approval.json", buildApprovalVector},
		{"transaction_result.json", buildResultVector},
		{"tx_intent.json", buildIntentVector},
		{"vault_acceptance.json", buildVaultAcceptanceVector},
		{"vault_manifest.json", buildVaultManifestVector},
		{"vault_manifest_v2.json", buildVaultManifestV2Vector},
	}

	files := make([]vectorFile, 0, len(producers))

	for _, producer := range producers {
		content, err := producer.build()
		if err != nil {
			return nil, fmt.Errorf("building %s: %w", producer.name, err)
		}

		files = append(files, vectorFile{name: producer.name, content: content})
	}

	return files, nil
}
