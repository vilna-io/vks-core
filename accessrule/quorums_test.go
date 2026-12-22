package accessrule_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/accessrule"
)

func TestMinimalQuorumsForTheDemoRule(t *testing.T) {
	t.Parallel()

	p := ids(3)
	r := accessrule.Rule{Required: p[:1], Optional: p[1:], Threshold: 1}
	got, err := r.MinimalQuorums()
	require.NoError(t, err)
	require.Len(t, got, 2,
		"owner AND 1-of(limits, manager) has 2 minimal quorums, got %d", len(got))

	for _, q := range got {
		require.Len(t, q, 2,
			"quorum %v: want 2 members", q)
	}
}

// Every required signer must appear in every minimal quorum.
func TestEveryRequiredSignerIsInEveryMinimalQuorum(t *testing.T) {
	t.Parallel()

	for _, rule := range enumerateRules(t) {
		quorums, err := rule.MinimalQuorums()
		if err != nil {
			continue // invalid rules are covered by TestValidateRejects
		}

		for _, quorum := range quorums {
			members := map[uuid.UUID]bool{}
			for _, m := range quorum {
				members[m] = true
			}

			for _, req := range rule.Required {
				require.True(t, members[req],
					"required signer %s missing from minimal quorum %v", req, quorum)
			}
		}
	}
}

// Property: a minimal quorum is itself authorized, and removing any single
// member from it leaves an unauthorized set. That is the definition of
// "minimal" — and the first half is checked explicitly, not assumed: without
// it, a MinimalQuorums that under-generated (e.g. combined Required with
// Threshold-1 instead of Threshold optional members) would produce quorums
// that were never authorized in the first place, and the shrinking check
// below would pass vacuously on every one of them.
func TestRemovingAnyMemberBreaksAuthorization(t *testing.T) {
	t.Parallel()

	for _, rule := range enumerateRules(t) {
		quorums, err := rule.MinimalQuorums()
		if err != nil {
			continue
		}

		for _, quorum := range quorums {
			require.True(t, rule.Authorizes(quorum),
				"minimal quorum %v is not itself authorized", quorum)

			for i := range quorum {
				smaller := append(append([]uuid.UUID{}, quorum[:i]...), quorum[i+1:]...)
				require.False(t, rule.Authorizes(smaller),
					"quorum %v is not minimal: %v still authorizes", quorum, smaller)
			}
		}
	}
}

// Property: MinimalQuorums returns exactly the combinatorially expected
// number of quorums for the rule's own parameters, and no two of them are
// the same set (checked as "no containment", since two equal-cardinality
// sets can only be in a containment relation by being equal).
//
// The count check is the load-bearing half. All minimal quorums for one rule
// share the same cardinality (len(Required) + Threshold), so unequal ones
// can never stand in a subset relation — the containment walk alone cannot
// detect under- or over-generation, only accidental duplicates. Deriving the
// expected count from the rule's own Optional/Threshold, independently of
// whatever MinimalQuorums produced, is what catches a combination generator
// that silently drops or duplicates entries. See combinationCount's doc
// comment for why it does not call accessrule's own combinatorics to compute
// that expectation.
func TestMinimalQuorumSetIsCompleteAndDistinct(t *testing.T) {
	t.Parallel()

	for _, rule := range enumerateRules(t) {
		quorums, err := rule.MinimalQuorums()
		if err != nil {
			continue // invalid rules are covered by TestValidateRejects
		}

		want := combinationCount(len(rule.Optional), rule.Threshold)
		require.Len(t, quorums, want,
			"rule %+v: got %d minimal quorums, want C(%d,%d)=%d",
			rule, len(quorums), len(rule.Optional), rule.Threshold, want)

		for i, a := range quorums {
			for j, b := range quorums {
				require.False(t, i != j && subsetOf(b, a),
					"quorum %v contains %v", a, b)
			}
		}
	}
}

// TestMinimalQuorumsRejectsTooManyCombinations is a sanity check that a rule
// far past every bound MinimalQuorums enforces still errors cleanly: 10
// optional signers is both more than MaxParticipants (5) and, at
// Threshold=5, would combine to C(10,5) = 252 minimal quorums, more than
// MaxQuorums (16). Final review, the accessrule.binomial DoS: before the
// participant-count guard existed, this rule's C(10,5) = 252 was the
// MaxQuorums bound's own reason for existing; now the participant-count
// guard intercepts first (10 > 5), and TestMinimalQuorumsRejectsExcessiveParticipants
// below is what actually exercises that boundary precisely.
// enumerateRules never reaches either bound: with at most MaxParticipants
// participants, the largest possible combination count is C(5,2) = 10,
// under MaxQuorums.
func TestMinimalQuorumsRejectsTooManyCombinations(t *testing.T) {
	t.Parallel()

	p := ids(10)
	r := accessrule.Rule{Optional: p, Threshold: 5} // 10 signers; C(10,5) = 252
	_, err := r.MinimalQuorums()
	require.Error(t, err,
		"want error, got nil")

	require.ErrorIs(t, err, accessrule.ErrRuleInvalid)
}

// TestMinimalQuorumsRejectsExcessiveParticipantsPromptly is the final
// review's fix for an unauthenticated denial of service: MinimalQuorums
// used to compute binomial(len(Optional), Threshold) and compare it against
// MaxQuorums with no bound on len(Optional) itself, so binomial(62, 28) --
// int arithmetic overflowing partway through the incremental product,
// verified independently: it returned -309196571788882235 -- passed the
// "> MaxQuorums" guard, and combinations went on to actually try to
// enumerate C(62,28) ≈ 3.5×10^17 subsets. AccountCertificate.Verify's check
// 10 calls MinimalQuorums unconditionally and Verify runs all thirteen
// checks regardless of check 1's verdict (TestVerifyDoesNotHangOnAnOversizedRule,
// certificate_test.go, is the same proof one layer up), so this was
// reachable from about 2.5 KB of signer UUIDs in a hub-supplied manifest,
// with no identity key or authentication needed.
//
// The assertion that matters is that this *returns*, not merely that it
// errors: a version of this test that only checked the error would still
// pass if MinimalQuorums hung and the fix were reverted, because a hung
// goroutine never reaches either assertion. Racing MinimalQuorums against a
// generous timeout is what makes a removed guard fail this test instead of
// hanging the whole test binary.
func TestMinimalQuorumsRejectsExcessiveParticipantsPromptly(t *testing.T) {
	t.Parallel()
	rule := accessrule.Rule{Optional: ids(62), Threshold: 28} // C(62,28) ≈ 3.5×10^17
	type result struct {
		quorums []accessrule.Quorum
		err     error
	}

	done := make(chan result, 1)

	go func() {
		quorums, err := rule.MinimalQuorums()
		done <- result{quorums, err}
	}()

	select {
	case res := <-done:
		require.Error(t, res.err, "want error, got %d quorums", len(res.quorums))

		require.ErrorIs(t, res.err, accessrule.ErrRuleInvalid)
	case <-time.After(2 * time.Second):
		require.FailNow(t, "MinimalQuorums did not return within 2s for a 62-optional-signer rule -- "+
			"the participant-count guard is missing or was bypassed")
	}
}

// TestMinimalQuorumsAtTheMaxParticipantsBoundary checks the new
// participant-count guard at its exact edge, the same way the pre-existing
// MaxQuorums boundary test (now accessrule.TestBinomialAtTheMaxQuorumsValue,
// quorums_internal_test.go -- see its doc comment for why it moved) checked
// MaxQuorums: exactly MaxParticipants signers must be accepted,
// MaxParticipants+1 must be rejected, so an accidental off-by-one in the
// comparison (">" vs ">=") would show up here rather than only in a case
// far past the edge.
func TestMinimalQuorumsAtTheMaxParticipantsBoundary(t *testing.T) {
	t.Parallel()
	atLimit := accessrule.Rule{Optional: ids(accessrule.MaxParticipants), Threshold: 2}
	got, err := atLimit.MinimalQuorums()
	require.NoError(t, err,
		"%d signers is exactly MaxParticipants (%d), want no error: %v",
		accessrule.MaxParticipants, accessrule.MaxParticipants, err)

	const wantQuorums = 10 // C(5,2)
	require.Len(t, got, wantQuorums,
		"got %d minimal quorums, want %d", len(got), wantQuorums)
	overLimit := accessrule.Rule{Optional: ids(accessrule.MaxParticipants + 1), Threshold: 2}
	_, err = overLimit.MinimalQuorums()
	require.Error(t, err,
		"%d signers is one past MaxParticipants (%d), want an error",
		accessrule.MaxParticipants+1, accessrule.MaxParticipants)

	require.ErrorIs(t, err, accessrule.ErrRuleInvalid)
}

// enumerateRules genuinely enumerates: for every participant count from
// accessrule.MinParticipants to accessrule.MaxParticipants, every way to
// split that many participants into required/optional (each of the 2^n
// subsets becomes Required, its complement Optional), and every threshold
// from 0 to len(optional). This produces 188 rules across n=2..5, including
// ones that Validate would reject (e.g. optional non-empty with threshold
// zero) — MinimalQuorums does not perform those checks, so such rules still
// exercise the property assertions rather than being silently skipped.
func enumerateRules(t *testing.T) []accessrule.Rule {
	t.Helper()

	var rules []accessrule.Rule

	for count := accessrule.MinParticipants; count <= accessrule.MaxParticipants; count++ {
		participants := ids(count)

		for mask := range 1 << count {
			var required, optional []uuid.UUID

			for i := range count {
				if mask&(1<<i) != 0 {
					required = append(required, participants[i])
				} else {
					optional = append(optional, participants[i])
				}
			}

			for k := 0; k <= len(optional); k++ {
				rules = append(rules, accessrule.Rule{
					Required:  required,
					Optional:  optional,
					Threshold: k,
				})
			}
		}
	}

	return rules
}

// combinationCount returns C(total, size), the number of size-element
// subsets of a total-element set. It is written independently of
// accessrule's own binomial (unexported, and unreachable from this external
// test package regardless): if MinimalQuorums's combination generator ever
// under- or over-produces, this must not compute the same wrong answer by
// sharing the buggy logic.
func combinationCount(total, size int) int {
	if size < 0 || size > total {
		return 0
	}

	numerator := 1
	denominator := 1

	for i := range size {
		numerator *= total - i
		denominator *= i + 1
	}

	return numerator / denominator
}

// subsetOf reports whether every member of b is also a member of a.
func subsetOf(b, a accessrule.Quorum) bool {
	members := make(map[uuid.UUID]bool, len(a))
	for _, id := range a {
		members[id] = true
	}

	for _, id := range b {
		if !members[id] {
			return false
		}
	}

	return true
}

// The smallest signing set is the size every minimal quorum shares: all
// required signers plus exactly Threshold optional ones.
func TestMinSigningSetSize(t *testing.T) {
	t.Parallel()

	fixedIDs := func(from, n int) []accessrule.SignerID {
		out := make([]accessrule.SignerID, n)
		for i := range out {
			out[i] = uuid.MustParse("019d0000-0000-7000-8000-000000000000")
			out[i][15] = byte(from + i + 1)
		}

		return out
	}

	cases := []struct {
		r    accessrule.Rule
		want int
	}{
		{accessrule.Rule{Optional: fixedIDs(0, 3), Threshold: 2}, 2},                           // 2 of 3
		{accessrule.Rule{Required: fixedIDs(0, 1), Optional: fixedIDs(1, 2), Threshold: 1}, 2}, // required + 1 of 2
		{accessrule.Rule{Optional: fixedIDs(0, 5), Threshold: 3}, 3},                           // 3 of 5
		{accessrule.Rule{Required: fixedIDs(0, 2)}, 2},                                         // 2 of 2
		{accessrule.Rule{Optional: fixedIDs(0, 4), Threshold: 2}, 2},                           // 2 of 4
	}

	for _, tc := range cases {
		require.Equal(t, tc.want, tc.r.MinSigningSetSize())

		quorums, err := tc.r.MinimalQuorums()
		require.NoError(t, err)

		for _, q := range quorums {
			require.Len(t, q, tc.want, "every minimal quorum has the smallest signing set's size")
		}
	}
}
