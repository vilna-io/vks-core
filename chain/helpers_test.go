package chain_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"
)

// The suite an account carries has to be the one its format derives:
// ValidateAccount is the check that retires the families' own suite
// comparisons, so the mismatch case -- an Ed25519 suite on an EVM format --
// is its named refusal.
func TestValidateAccountRefusesSuiteMismatch(t *testing.T) {
	t.Parallel()

	acc := chain.Account{
		Format:    protocol.AddressFormatEVM,
		Suite:     protocol.SuiteCBMPCEddsaMPACv1,
		PublicKey: freshSecp256k1Pub(t),
	}

	err := chain.ValidateAccount(acc)
	require.ErrorIs(t, err, chain.ErrSuiteMismatch)
}

// ValidateAccount accepts exactly what NewAccount builds -- the round trip
// through both is the contract callers rely on when an account crosses the
// seam a second time.
func TestValidateAccountAcceptsWhatNewAccountBuilt(t *testing.T) {
	t.Parallel()

	acc, err := chain.NewAccount(protocol.AddressFormatEVM, freshSecp256k1Pub(t))
	require.NoError(t, err)

	require.NoError(t, chain.ValidateAccount(acc))
}

func TestValidateAccountRefusesAMalformedKey(t *testing.T) {
	t.Parallel()

	acc := chain.Account{
		Format:    protocol.AddressFormatEVM,
		Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
		PublicKey: []byte{0x04, 0x01, 0x02},
	}

	err := chain.ValidateAccount(acc)
	require.ErrorIs(t, err, chain.ErrPublicKeyMalformed)
}

// Both an undeclared format string and a declared script format derive no
// single-key suite, so neither can agree with any suite an account carries.
func TestValidateAccountRefusesAFormatWithNoSuite(t *testing.T) {
	t.Parallel()

	for _, format := range []protocol.AddressFormat{
		"no-such-format", protocol.AddressFormatP2WSH, protocol.AddressFormatP2WSHTestnet,
	} {
		acc := chain.Account{
			Format:    format,
			Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
			PublicKey: freshSecp256k1Pub(t),
		}

		err := chain.ValidateAccount(acc)
		require.ErrorIs(t, err, chain.ErrUnsupportedAddressFormat, "format %s", format)
	}
}

// The panic in NewAccount and ValidateAccount fires only if the protocol
// table names a suite keyprofile does not know -- a disagreement between two
// packages of this module, not a caller's mistake. This test walks the whole
// table so the disagreement surfaces here, as a test failure, before it can
// surface as a panic in production.
func TestEverySuiteTheTableNamesHasAKeyProfile(t *testing.T) {
	t.Parallel()

	for _, format := range protocol.AddressFormatValues() {
		suite, ok := protocol.SuiteOf(format)
		if !ok {
			continue // a script format names no suite; nothing to check
		}

		_, ok = keyprofile.For(suite)
		require.True(t, ok, "format %s names suite %s, which has no key profile", format, suite)
	}
}
