package evm_test

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/evm"
)

// These tests verify certificate address derivation with the EVM implementation.
// They live in this module to avoid a root-module dependency on chain/evm.
// Other certificate fields are intentionally omitted: VerifyDraft collects all
// checks, so unrelated failures do not prevent inspecting address derivation.

// minimalCertificateFor returns an AccountCertificate carrying just enough
// for check 7 to run. addr is the caller's choice, so the negative test can
// pass one that does not match.
func minimalCertificateFor(pub []byte, addr string) *artifacts.AccountCertificate {
	return &artifacts.AccountCertificate{
		AccountID: uuid.Must(uuid.NewV7()),
		AccountManifest: artifacts.AccountManifest{
			AddressFormat: protocol.AddressFormatEVM,
			Protocol: artifacts.ProtocolBlock{
				Suite: protocol.SuiteCBMPCEcdsaMPACv1,
				Curve: protocol.CurveSecp256k1,
			},
		},
		PublicKey: pub,
		Address:   addr,
	}
}

// findCheck returns the Check named name from res, and whether it was
// present at all -- Verify/VerifyDraft always run every check, so a missing
// name would itself be a bug in the fixture, not in the code under test.
func findCheck(t *testing.T, res artifacts.VerifyResult, name string) artifacts.Check {
	t.Helper()

	for _, c := range res.Checks {
		if c.Name == name {
			return c
		}
	}

	require.FailNowf(t, "missing verification check", "VerifyResult has no check named %q", name)

	return artifacts.Check{}
}

// realFamilySet is the one-member set a real EVM-serving process would
// carry: the production family itself, keyed by its own id.
func realFamilySet() chain.Set {
	//nolint:exhaustive // a composition root for one family is deliberately partial; the production rule this lint polices is for the serving process's map, and this test verifies exactly this one member
	return chain.Set{protocol.FamilyEVM: evm.Family{}}
}

// TestCertificateCheckSevenAcceptsTheRealFamilysAddress proves the real
// chain/evm.Family -- not artifacts' own test stand-in -- derives the
// address AccountCertificate.VerifyDraft's check 7 expects, for a genuine
// secp256k1 public key.
func TestCertificateCheckSevenAcceptsTheRealFamilysAddress(t *testing.T) {
	t.Parallel()

	pub := mustDecodeHex(t, gPublicKeyHex)

	acc, err := chain.NewAccount(protocol.AddressFormatEVM, pub)
	require.NoError(t, err,
		"NewAccount: %v", err)

	addr, err := evm.DeriveAddress(acc)
	require.NoError(t, err,
		"DeriveAddress: %v", err)

	cert := minimalCertificateFor(pub, addr)

	check := findCheck(t, cert.VerifyDraft(realFamilySet()), "address derives from public key")
	require.True(t, check.Passed,
		"check 7 failed against the real production family: %s", check.Detail)
}

// TestCertificateCheckSevenRejectsAnAddressDifferingOnlyInCase is the
// negative counterpart the task's dispatch names explicitly: an address
// that differs from the real EIP-55 checksum only in letter case must
// still be rejected -- check 7 compares byte for byte, not
// case-insensitively, so a hostile hub cannot substitute a
// same-bytes-different-case address for the real one.
func TestCertificateCheckSevenRejectsAnAddressDifferingOnlyInCase(t *testing.T) {
	t.Parallel()

	pub := mustDecodeHex(t, gPublicKeyHex)

	acc, err := chain.NewAccount(protocol.AddressFormatEVM, pub)
	require.NoError(t, err)

	addr, err := evm.DeriveAddress(acc)
	require.NoError(t, err)

	wrongCase := strings.ToLower(addr)
	require.NotEqual(t, addr, wrongCase,
		"test fixture: the real EIP-55 address has no uppercase letters to lowercase")

	cert := minimalCertificateFor(pub, wrongCase)

	check := findCheck(t, cert.VerifyDraft(realFamilySet()), "address derives from public key")
	require.False(t, check.Passed,
		"check 7 passed a certificate whose address differs from the derived one only in case")
}
