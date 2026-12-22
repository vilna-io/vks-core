package support_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/support"
)

func TestParseCapability(t *testing.T) {
	t.Parallel()

	for _, in := range []string{"vault.accept.v1", "family.evm.v1", "a.b.v12", "reshare.member.v3"} {
		got, err := support.ParseCapability(in)
		require.NoError(t, err, in)
		require.Equal(t, support.Capability(in), got)
	}

	maxLen := "a." + strings.Repeat("b", support.MaxCapabilityBytes-5) + ".v1"
	require.Len(t, maxLen, support.MaxCapabilityBytes)
	_, err := support.ParseCapability(maxLen)
	require.NoError(t, err)

	rejected := []string{
		"", "vault.accept", "vault.accept.v0", "vault.accept.v01", "Vault.accept.v1",
		"vault..v1", ".v1", "v1", maxLen + "x", strings.Repeat("a", support.MaxCapabilityBytes+1),
	}
	for _, in := range rejected {
		_, err := support.ParseCapability(in)
		require.ErrorIs(t, err, support.ErrInvalid, "%q", in)
	}
}

func TestNormalizeCapabilities(t *testing.T) {
	t.Parallel()

	got, err := support.NormalizeCapabilities([]string{"b.x.v1", "a.x.v1"})
	require.NoError(t, err)
	require.Equal(t, []support.Capability{"a.x.v1", "b.x.v1"}, got)

	empty, err := support.NormalizeCapabilities(nil)
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Empty(t, empty)

	_, err = support.NormalizeCapabilities([]string{"a.x.v1", "a.x.v1"})
	require.ErrorIs(t, err, support.ErrInvalid)

	_, err = support.NormalizeCapabilities([]string{"a.x.v1", "Bad"})
	require.ErrorIs(t, err, support.ErrInvalid)

	atLimit := make([]string, support.MaxCapabilities)
	for i := range atLimit {
		atLimit[i] = fmt.Sprintf("a.x%d.v1", i)
	}
	_, err = support.NormalizeCapabilities(atLimit)
	require.NoError(t, err)

	overLimit := append(append([]string{}, atLimit...), "z.x.v1")
	_, err = support.NormalizeCapabilities(overLimit)
	require.ErrorIs(t, err, support.ErrInvalid)
}

func TestSetMissing(t *testing.T) {
	t.Parallel()

	set := support.CapabilitySet([]support.Capability{support.VaultAcceptV1, support.AccountDKGV1})
	require.True(t, set.Has(support.VaultAcceptV1))
	require.False(t, set.Has(support.TransactionSignV1))

	require.Equal(t,
		[]support.Capability{support.TransactionSignV1, support.AccountActivateV1},
		set.Missing(support.TransactionSignV1, support.VaultAcceptV1, support.AccountActivateV1))
	require.Empty(t, set.Missing())
	require.NotNil(t, set.Missing())
}

func TestFamilyV1(t *testing.T) {
	t.Parallel()

	require.Equal(t, support.Capability("family.evm.v1"), support.FamilyV1(protocol.FamilyEVM))
	_, err := support.ParseCapability(string(support.FamilyV1(protocol.FamilyEVM)))
	require.NoError(t, err)
}

func TestCapabilityConstants(t *testing.T) {
	t.Parallel()

	require.Equal(t, "vault.accept.v1", string(support.VaultAcceptV1))
	require.Equal(t, "account.dkg.v1", string(support.AccountDKGV1))
	require.Equal(t, "account.activate.v1", string(support.AccountActivateV1))
	require.Equal(t, "transaction.sign.v1", string(support.TransactionSignV1))
	for _, c := range []support.Capability{support.VaultAcceptV1, support.AccountDKGV1, support.AccountActivateV1, support.TransactionSignV1} {
		_, err := support.ParseCapability(string(c))
		require.NoError(t, err)
	}

	require.Equal(t, "vault.revise.v1", string(support.VaultReviseV1))
	require.Equal(t, "account.backup.v1", string(support.AccountBackupV1))
	require.Equal(t, "account.restore.v1", string(support.AccountRestoreV1))
	for _, c := range []support.Capability{support.VaultReviseV1, support.AccountBackupV1, support.AccountRestoreV1} {
		_, err := support.ParseCapability(string(c))
		require.NoError(t, err)
	}
}
