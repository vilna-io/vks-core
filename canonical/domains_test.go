package canonical_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/canonical"
)

// TestDomainsAreExactlyTheV1Set states the whole registry as literal
// strings, not as the constants that produce it. A test written in terms of
// the constants would follow a renamed or re-valued separator silently, and
// a separator's value is the one thing in this package that must not move
// without somebody noticing: it is what keeps a signature over one artifact
// from replaying as a signature over another.
func TestDomainsAreExactlyTheV1Set(t *testing.T) {
	t.Parallel()

	want := []canonical.Domain{
		"VKS_VAULT_MANIFEST_V1",
		"VKS_VAULT_ACCEPTANCE_V1",
		"VKS_ACCOUNT_MANIFEST_V1",
		"VKS_DKG_ATTESTATION_V1",
		"VKS_ACTIVATION_CHALLENGE_V1",
		"VKS_ACTIVATION_ATTESTATION_V1",
		"VKS_ACCOUNT_CERTIFICATE_V1",
		"VKS_CERTIFICATE_ACCEPTANCE_V1",
		"VKS_RELAY_ENVELOPE_V1",
		"VKS_AUDIT_EVENT_V1",
		"VKS_TX_INTENT_V1",
		"VKS_TX_APPROVAL_V1",
		"VKS_TX_RESULT_V1",
		"VKS_ACCESS_STRUCTURE_V1",
		"VKS_SIGNER_HELLO_V1",
		"VKS_HUB_HELLO_V1",
		"VKS_ENROLLMENT_CHALLENGE_V1",
		"VKS_SUPPORT_POLICY_V1",
		"VKS_SUPPORT_REFUSAL_V1",
		"VKS_KEY_ATTESTATION_V1",
		"VKS_RECOVERY_KEY_V1",
		"VKS_RECOVERY_KEY_SET_V1",
		"VKS_SHARE_BACKUP_V1",
		"VKS_SHARE_BACKUP_HASH_V1",
		"VKS_SHARE_BACKUP_LABEL_V1",
		"VKS_BACKUP_ATTESTATION_V1",
		"VKS_RESTORE_PART_ENVELOPE_V1",
		"VKS_SHARE_RESTORE_PART_V1",
		"VKS_SHARE_RESTORE_ATTESTATION_V1",
	}

	require.ElementsMatch(t, want, canonical.Domains())
	require.Len(t, domainSet(t, canonical.Domains()), len(want),
		"Domains contains a duplicate separator")
}

func domainSet(t *testing.T, domains []canonical.Domain) map[canonical.Domain]struct{} {
	t.Helper()

	set := make(map[canonical.Domain]struct{}, len(domains))
	for _, domain := range domains {
		require.NotContains(t, string(domain), "\x00",
			"domain %q contains the canonical domain/body separator", domain)
		set[domain] = struct{}{}
	}

	return set
}
