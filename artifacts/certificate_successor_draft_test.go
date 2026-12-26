package artifacts_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
)

// successorDraftCheckNames is the list VerifySuccessorDraft runs, in order:
// its own two checks, then the relation checks of VerifySuccessor.
func successorDraftCheckNames() []string {
	return append([]string{
		"predecessor verifies",
		"successor verifies as a draft",
	}, successorCheckNames()[1:]...)
}

// requireOnlySuccessorDraftCheckFails asserts that name is the one check of
// VerifySuccessorDraft that fails, with a detail.
func requireOnlySuccessorDraftCheckFails(t *testing.T, result artifacts.VerifyResult, name string) {
	t.Helper()

	require.False(t, result.OK())
	require.Equal(t, successorDraftCheckNames(), checkNames(result))

	for _, check := range result.Checks {
		if check.Name == name {
			require.False(t, check.Passed, "check %q passed", name)
			require.NotEmpty(t, check.Detail, "check %q failed without saying why", name)

			continue
		}

		require.True(t, check.Passed, "check %q failed as well: %s", check.Name, check.Detail)
	}
}

// TestVerifySuccessorDraftAcceptsASuccessorWithoutAcceptances: a successor
// nobody accepted yet passes against its final predecessor, of either
// layout, while VerifySuccessor refuses the same pair for the missing
// acceptances alone.
func TestVerifySuccessorDraftAcceptsASuccessorWithoutAcceptances(t *testing.T) {
	t.Parallel()

	cases := map[string]func(t *testing.T) successorPair{
		"layout-2 predecessor": depthOneSuccessor,
		"layout-1 predecessor": func(t *testing.T) successorPair {
			t.Helper()

			prev := demoCertificate(t)
			entries, keys := layout1Lineage(t, 1)

			return successorPair{prev: prev, next: demoSuccessorCertificate(t, prev, entries[:2], keys, nil)}
		},
	}

	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			pair := build(t)
			prev, draft := pair.prev, pair.next
			draft.Acceptances = nil

			result := artifacts.VerifySuccessorDraft(prev, draft, verifySet())

			failure, failed := result.FirstFailure()
			require.False(t, failed, "check %q failed: %s", failure.Name, failure.Detail)
			require.Equal(t, successorDraftCheckNames(), checkNames(result))

			requireOnlySuccessorCheckFails(t, artifacts.VerifySuccessor(prev, draft, verifySet()),
				"both certificates verify")
		})
	}
}

// TestVerifySuccessorDraftDoesNotReadTheSuccessorsAcceptances: the result is
// the same for a successor with every acceptance and for one whose
// acceptances do not verify, so passing never means the successor is final.
func TestVerifySuccessorDraftDoesNotReadTheSuccessorsAcceptances(t *testing.T) {
	t.Parallel()

	pair := depthOneSuccessor(t)
	prev, next := pair.prev, pair.next

	require.True(t, artifacts.VerifySuccessorDraft(prev, next, verifySet()).OK())

	next.Acceptances[0].IdentitySignature = append([]byte{}, next.Acceptances[1].IdentitySignature...)

	require.False(t, next.Verify(verifySet()).OK(), "the fixture must break an acceptance")
	require.True(t, artifacts.VerifySuccessorDraft(prev, next, verifySet()).OK())
}

// TestVerifySuccessorDraftRefusesAPredecessorWithoutItsAcceptances: only the
// successor may be a draft.
func TestVerifySuccessorDraftRefusesAPredecessorWithoutItsAcceptances(t *testing.T) {
	t.Parallel()

	pair := depthOneSuccessor(t)
	prev, draft := pair.prev, pair.next
	prev.Acceptances = prev.Acceptances[1:]
	draft.Acceptances = nil

	requireOnlySuccessorDraftCheckFails(t, artifacts.VerifySuccessorDraft(prev, draft, verifySet()),
		"predecessor verifies")
}

// TestVerifySuccessorDraftRefusesASuccessorThatFailsAsADraft: the successor
// lacks the activation test of one minimal quorum, which no relation check
// reads.
func TestVerifySuccessorDraftRefusesASuccessorThatFailsAsADraft(t *testing.T) {
	t.Parallel()

	pair := depthOneSuccessor(t)
	prev, draft := pair.prev, pair.next
	draft.Acceptances = nil
	draft.ActivationTests = draft.ActivationTests[1:]

	require.False(t, draft.VerifyDraft(verifySet()).OK(), "the fixture must fail as a draft")
	requireOnlySuccessorDraftCheckFails(t, artifacts.VerifySuccessorDraft(prev, draft, verifySet()),
		"successor verifies as a draft")
}

// TestVerifySuccessorDraftRefusesALayout1Successor: a layout-1 certificate
// verifies on its own, so only the layout rule refuses it as a successor.
func TestVerifySuccessorDraftRefusesALayout1Successor(t *testing.T) {
	t.Parallel()

	prev, next := demoCertificateV2(t), demoCertificate(t)
	require.True(t, next.VerifyDraft(verifySet()).OK())

	result := artifacts.VerifySuccessorDraft(prev, next, verifySet())
	require.Equal(t, successorDraftCheckNames(), checkNames(result))

	check := checkNamed(t, result, "successor verifies as a draft")
	require.False(t, check.Passed)
	require.Contains(t, check.Detail, "layout 1")

	// The final form applies the same rule: next verifies in full as well.
	require.True(t, next.Verify(verifySet()).OK())

	check = checkNamed(t, artifacts.VerifySuccessor(prev, next, verifySet()), "both certificates verify")
	require.False(t, check.Passed)
	require.Contains(t, check.Detail, "layout 1")
}

// TestVerifySuccessorDraftRunsTheRelationChecksOfVerifySuccessor: for a
// successor that breaks one relation with its predecessor, the draft check
// fails the relation check of that name alone and reports all six exactly as
// VerifySuccessor does for the same pair. The successor is edited after it
// was signed, so its own verification fails too; the two checks before the
// relation checks are not part of this comparison.
func TestVerifySuccessorDraftRunsTheRelationChecksOfVerifySuccessor(t *testing.T) {
	t.Parallel()

	cases := map[string]func(t *testing.T, prev, next *artifacts.AccountCertificate){
		"successor names its predecessor": func(t *testing.T, _, next *artifacts.AccountCertificate) {
			t.Helper()

			next.PreviousCertificateHash = demoCertificate(t).Hash()
		},
		"account, key and address are unchanged": func(t *testing.T, _, next *artifacts.AccountCertificate) {
			t.Helper()

			next.AccountID = testUUID(t, 0x0e)
		},
		"key epoch increases": func(_ *testing.T, prev, next *artifacts.AccountCertificate) {
			next.KeyEpoch = prev.KeyEpoch
		},
		"predecessor lineage is a proper prefix": func(_ *testing.T, _, next *artifacts.AccountCertificate) {
			next.Lineage = next.Lineage[:1]
		},
		"origins match holder changes": func(_ *testing.T, _, next *artifacts.AccountCertificate) {
			for _, a := range next.KeyAttestations {
				a.Origin = artifacts.KeyOriginRestored
			}
		},
		"own public shares are unchanged": func(t *testing.T, _, next *artifacts.AccountCertificate) {
			t.Helper()

			next.KeyAttestations[0].OwnPublicShare = ownShare(t, 50)
		},
	}

	require.Len(t, cases, len(successorCheckNames())-1, "one case per relation check")

	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			pair := depthOneSuccessor(t)
			prev, next := pair.prev, pair.next
			edit(t, prev, next)

			draft := artifacts.VerifySuccessorDraft(prev, next, verifySet())
			final := artifacts.VerifySuccessor(prev, next, verifySet())

			require.Equal(t, successorDraftCheckNames(), checkNames(draft))
			require.Equal(t, final.Checks[1:], draft.Checks[2:])

			for _, check := range draft.Checks[2:] {
				require.Equal(t, check.Name != name, check.Passed,
					"only relation check %q may fail, %q: %s", name, check.Name, check.Detail)
			}
		})
	}
}

func TestVerifySuccessorDraftNeverPanics(t *testing.T) {
	t.Parallel()

	cases := map[string]func(t *testing.T) (*artifacts.AccountCertificate, *artifacts.AccountCertificate){
		"nil predecessor": func(t *testing.T) (*artifacts.AccountCertificate, *artifacts.AccountCertificate) {
			t.Helper()

			return nil, depthOneSuccessor(t).next
		},
		"nil successor": func(t *testing.T) (*artifacts.AccountCertificate, *artifacts.AccountCertificate) {
			t.Helper()

			return demoCertificateV2(t), nil
		},
		"both nil": func(*testing.T) (*artifacts.AccountCertificate, *artifacts.AccountCertificate) {
			return nil, nil
		},
	}

	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			prev, next := build(t)

			var result artifacts.VerifyResult

			require.NotPanics(t, func() { result = artifacts.VerifySuccessorDraft(prev, next, verifySet()) })
			require.Equal(t, successorDraftCheckNames(), checkNames(result))

			for _, c := range result.Checks {
				require.False(t, c.Passed, "check %q passed without a certificate", c.Name)
				require.NotEmpty(t, c.Detail, "check %q failed without saying why", c.Name)
			}
		})
	}

	require.NotPanics(t, func() {
		zero := &artifacts.AccountCertificate{Version: artifacts.AccountCertificateVersion2}
		require.False(t, artifacts.VerifySuccessorDraft(zero, zero, verifySet()).OK())
	})
}
