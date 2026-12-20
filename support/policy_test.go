package support_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/support"
)

const (
	day    int64 = 24 * 60 * 60 * 1000
	baseMs int64 = 1_800_000_000_000
)

// fixturePolicy has two lines: 0.9, released at T0 and supported until
// T0+20d, and 0.10, released at T0+10d with latest patch 3 and patch 2
// mandatory from T0+15d.
func fixturePolicy() *support.Policy {
	return &support.Policy{
		Version:        support.PolicyVersion,
		HubID:          uuid.MustParse("6f1c2b0e-3d4a-4f5b-8c6d-7e8f9a0b1c2d"),
		IssuedAtUnixMs: baseMs + 10*day,
		Lines: []support.PolicyLine{
			{
				Line:                 support.Line{Major: 0, Minor: 9},
				ReleasedAtUnixMs:     baseMs,
				SupportedUntilUnixMs: baseMs + 20*day,
				Detail:               "0.9 reaches end of support",
			},
			{
				Line:                   support.Line{Major: 0, Minor: 10},
				LatestPatch:            3,
				ReleasedAtUnixMs:       baseMs + 10*day,
				MinimumPatch:           2,
				MinimumPatchFromUnixMs: baseMs + 15*day,
				Detail:                 "0.10.2 fixes a signing bug",
			},
		},
	}
}

func release(t *testing.T, s string) support.Release {
	t.Helper()

	r, err := support.ParseRelease(s)
	require.NoError(t, err)

	return r
}

func TestPolicyValidateAcceptsFixture(t *testing.T) {
	t.Parallel()

	require.NoError(t, fixturePolicy().Validate())

	single := fixturePolicy()
	single.Lines = single.Lines[1:]
	require.NoError(t, single.Validate())

	maxLines := fixturePolicy()
	maxLines.Lines = make([]support.PolicyLine, support.MaxPolicyLines)
	for i := range maxLines.Lines {
		maxLines.Lines[i] = support.PolicyLine{
			Line:                 support.Line{Major: 1, Minor: uint64(i)},
			ReleasedAtUnixMs:     baseMs,
			SupportedUntilUnixMs: baseMs,
		}
	}
	maxLines.Lines[len(maxLines.Lines)-1].SupportedUntilUnixMs = 0
	require.NoError(t, maxLines.Validate())

	atBound := fixturePolicy()
	atBound.Lines[1].Line = support.Line{Major: support.MaxReleaseNumber, Minor: support.MaxReleaseNumber}
	atBound.Lines[1].LatestPatch = support.MaxReleaseNumber
	atBound.Lines[1].MinimumPatch = support.MaxReleaseNumber
	require.NoError(t, atBound.Validate())

	longDetail := fixturePolicy()
	longDetail.Lines[1].Detail = strings.Repeat("x", support.MaxDetailBytes)
	require.NoError(t, longDetail.Validate())
}

func TestPolicyValidateRefuses(t *testing.T) {
	t.Parallel()

	cases := policyShapeRefusals()
	cases["wrong version"] = func(p *support.Policy) { p.Version = support.PolicyVersion + 1 }
	cases["zero version"] = func(p *support.Policy) { p.Version = 0 }

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p := fixturePolicy()
			mutate(p)
			require.ErrorIs(t, p.Validate(), support.ErrInvalid)
		})
	}
}

// policyShapeRefusals are the mutations of fixturePolicy that Validate
// refuses, other than the version: a decoder reports a foreign version
// before it reads anything else.
func policyShapeRefusals() map[string]func(p *support.Policy) {
	return map[string]func(p *support.Policy){
		"nil hub id": func(p *support.Policy) { p.HubID = uuid.Nil },
		"no lines":   func(p *support.Policy) { p.Lines = nil },
		"too many lines": func(p *support.Policy) {
			p.Lines = make([]support.PolicyLine, support.MaxPolicyLines+1)
			for i := range p.Lines {
				p.Lines[i] = support.PolicyLine{
					Line:                 support.Line{Major: 1, Minor: uint64(i)},
					ReleasedAtUnixMs:     baseMs,
					SupportedUntilUnixMs: baseMs,
				}
			}
			p.Lines[len(p.Lines)-1].SupportedUntilUnixMs = 0
		},
		"unsorted lines": func(p *support.Policy) {
			p.Lines[0], p.Lines[1] = p.Lines[1], p.Lines[0]
			p.Lines[0].SupportedUntilUnixMs = baseMs + 20*day
			p.Lines[1].SupportedUntilUnixMs = 0
		},
		"duplicate lines": func(p *support.Policy) {
			p.Lines[0].Line = p.Lines[1].Line
		},
		"newest line with a deadline": func(p *support.Policy) { p.Lines[1].SupportedUntilUnixMs = baseMs + 30*day },
		"older line without a deadline": func(p *support.Policy) {
			p.Lines[0].SupportedUntilUnixMs = 0
		},
		"minimum patch above latest": func(p *support.Policy) { p.Lines[1].MinimumPatch = 4 },
		"detail over 256 bytes": func(p *support.Policy) {
			p.Lines[0].Detail = strings.Repeat("x", support.MaxDetailBytes+1)
		},
		"detail not UTF-8": func(p *support.Policy) { p.Lines[1].Detail = "fixes \xff" },
		"major above the wire bound": func(p *support.Policy) {
			p.Lines[1].Line.Major = support.MaxReleaseNumber + 1
		},
		"minor above the wire bound": func(p *support.Policy) {
			p.Lines[1].Line.Minor = support.MaxReleaseNumber + 1
		},
		"latest patch above the wire bound": func(p *support.Policy) {
			p.Lines[1].LatestPatch = support.MaxReleaseNumber + 1
		},
		"minimum patch above the wire bound": func(p *support.Policy) {
			p.Lines[1].LatestPatch = support.MaxReleaseNumber + 1
			p.Lines[1].MinimumPatch = support.MaxReleaseNumber + 1
		},
		"zero issue time":             func(p *support.Policy) { p.IssuedAtUnixMs = 0 },
		"negative issue time":         func(p *support.Policy) { p.IssuedAtUnixMs = -1 },
		"zero release time":           func(p *support.Policy) { p.Lines[0].ReleasedAtUnixMs = 0 },
		"negative release time":       func(p *support.Policy) { p.Lines[1].ReleasedAtUnixMs = -1 },
		"negative deadline":           func(p *support.Policy) { p.Lines[0].SupportedUntilUnixMs = -1 },
		"minimum patch without start": func(p *support.Policy) { p.Lines[1].MinimumPatchFromUnixMs = 0 },
		"minimum patch with negative start": func(p *support.Policy) {
			p.Lines[1].MinimumPatchFromUnixMs = -1
		},
		"start without minimum patch": func(p *support.Policy) { p.Lines[0].MinimumPatchFromUnixMs = baseMs },
	}
}

func TestPolicyEvaluate(t *testing.T) {
	t.Parallel()

	latest := release(t, "0.10.3")

	cases := []struct {
		name    string
		release string
		now     int64
		policy  func(p *support.Policy) // changes to the fixture, if any
		want    support.Verdict
	}{
		{
			name:    "rule 1: line newer than the policy",
			release: "0.11.0",
			now:     baseMs + 19*day,
			want: support.Verdict{Admitted: true, Status: support.Status{
				State:         support.StateSupported,
				LatestRelease: release(t, "0.11.0"),
			}},
		},
		{
			name:    "rule 2: line not in the policy",
			release: "0.8.0",
			now:     baseMs + 19*day,
			want: support.Verdict{
				MinimumRelease: release(t, "0.9.0"),
				Reason:         support.ReasonLineUnknown,
			},
		},
		{
			name:    "rule 3: line expired at its deadline",
			release: "0.9.0",
			now:     baseMs + 20*day,
			want: support.Verdict{
				MinimumRelease: release(t, "0.10.2"),
				Reason:         support.ReasonLineExpired,
				Detail:         "0.9 reaches end of support",
			},
		},
		{
			name:    "rule 3: expired line wins over a missing mandatory patch",
			release: "0.9.0",
			now:     baseMs + 20*day,
			policy: func(p *support.Policy) {
				p.Lines[0].LatestPatch = 1
				p.Lines[0].MinimumPatch = 1
				p.Lines[0].MinimumPatchFromUnixMs = baseMs + 5*day
			},
			want: support.Verdict{
				MinimumRelease: release(t, "0.10.2"),
				Reason:         support.ReasonLineExpired,
				Detail:         "0.9 reaches end of support",
			},
		},
		{
			name:    "rule 2: line between two policy lines",
			release: "1.0.0",
			now:     baseMs + 19*day,
			policy: func(p *support.Policy) {
				p.Lines[1].SupportedUntilUnixMs = baseMs + 40*day
				p.Lines = append(p.Lines, support.PolicyLine{
					Line:             support.Line{Major: 1, Minor: 1},
					LatestPatch:      4,
					ReleasedAtUnixMs: baseMs + 18*day,
				})
			},
			want: support.Verdict{
				MinimumRelease: release(t, "1.1.0"),
				Reason:         support.ReasonLineUnknown,
			},
		},
		{
			name:    "rule 5: patch newer than the policy knows",
			release: "0.10.5",
			now:     baseMs + 19*day,
			want: support.Verdict{Admitted: true, Status: support.Status{
				State:         support.StateSupported,
				LatestRelease: release(t, "0.10.5"),
			}},
		},
		{
			name:    "rule 3: one millisecond before the deadline",
			release: "0.9.0",
			now:     baseMs + 20*day - 1,
			want: support.Verdict{Admitted: true, Status: support.Status{
				State:                support.StateUpdateAvailable,
				LatestRelease:        latest,
				SupportedUntilUnixMs: baseMs + 20*day,
				Detail:               "0.9 reaches end of support",
			}},
		},
		{
			name:    "rule 4: mandatory patch in force",
			release: "0.10.1",
			now:     baseMs + 15*day,
			want: support.Verdict{
				MinimumRelease: release(t, "0.10.2"),
				Reason:         support.ReasonPatchRequired,
				Detail:         "0.10.2 fixes a signing bug",
			},
		},
		{
			name:    "rule 5: older line with a deadline",
			release: "0.9.0",
			now:     baseMs + 19*day,
			want: support.Verdict{Admitted: true, Status: support.Status{
				State:                support.StateUpdateAvailable,
				LatestRelease:        latest,
				SupportedUntilUnixMs: baseMs + 20*day,
				Detail:               "0.9 reaches end of support",
			}},
		},
		{
			name:    "rule 5: mandatory patch pending",
			release: "0.10.1",
			now:     baseMs + 14*day,
			want: support.Verdict{Admitted: true, Status: support.Status{
				State:                support.StateUpdateAvailable,
				LatestRelease:        latest,
				SupportedUntilUnixMs: baseMs + 15*day,
				UpdateRequired:       true,
				Reason:               support.ReasonPatchRequired,
				Detail:               "0.10.2 fixes a signing bug",
			}},
		},
		{
			name:    "rule 5: mandatory patch pending one millisecond before it is enforced",
			release: "0.10.1",
			now:     baseMs + 15*day - 1,
			want: support.Verdict{Admitted: true, Status: support.Status{
				State:                support.StateUpdateAvailable,
				LatestRelease:        latest,
				SupportedUntilUnixMs: baseMs + 15*day,
				UpdateRequired:       true,
				Reason:               support.ReasonPatchRequired,
				Detail:               "0.10.2 fixes a signing bug",
			}},
		},
		{
			name:    "rule 5: minimum patch met, update available",
			release: "0.10.2",
			now:     baseMs + 15*day,
			want: support.Verdict{Admitted: true, Status: support.Status{
				State:         support.StateUpdateAvailable,
				LatestRelease: latest,
			}},
		},
		{
			name:    "rule 5: latest release",
			release: "0.10.3",
			now:     baseMs + 30*day,
			want: support.Verdict{Admitted: true, Status: support.Status{
				State:         support.StateSupported,
				LatestRelease: latest,
			}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			policy := fixturePolicy()
			if tc.policy != nil {
				tc.policy(policy)
			}
			require.NoError(t, policy.Validate())
			require.Equal(t, tc.want, policy.Evaluate(release(t, tc.release), tc.now))
		})
	}
}

func TestPolicyEvaluatePendingPatchBeforeLineDeadline(t *testing.T) {
	t.Parallel()

	p := fixturePolicy()
	p.Lines[0].LatestPatch = 1
	p.Lines[0].MinimumPatch = 1
	p.Lines[0].MinimumPatchFromUnixMs = baseMs + 5*day
	require.NoError(t, p.Validate())

	pending := func(until int64) support.Verdict {
		return support.Verdict{Admitted: true, Status: support.Status{
			State:                support.StateUpdateAvailable,
			LatestRelease:        release(t, "0.10.3"),
			SupportedUntilUnixMs: until,
			UpdateRequired:       true,
			Reason:               support.ReasonPatchRequired,
			Detail:               "0.9 reaches end of support",
		}}
	}

	// The patch is enforced before the line expires.
	require.Equal(t, pending(baseMs+5*day), p.Evaluate(release(t, "0.9.0"), baseMs+4*day))

	// The line expires before the patch is enforced.
	p.Lines[0].MinimumPatchFromUnixMs = baseMs + 25*day
	require.Equal(t, pending(baseMs+20*day), p.Evaluate(release(t, "0.9.0"), baseMs+4*day))
}

func TestPolicyEvaluateMinimumRelease(t *testing.T) {
	t.Parallel()

	p := fixturePolicy()

	// Before the 0.10 patch is enforced the oldest acceptable release is 0.9.0.
	require.Equal(t,
		support.Verdict{MinimumRelease: release(t, "0.9.0"), Reason: support.ReasonLineUnknown},
		p.Evaluate(release(t, "0.8.5"), baseMs+14*day))

	// Once 0.9 expires but before the 0.10 patch is enforced it is 0.10.0.
	p.Lines[1].MinimumPatchFromUnixMs = baseMs + 25*day
	require.Equal(t,
		support.Verdict{MinimumRelease: release(t, "0.10.0"), Reason: support.ReasonLineUnknown},
		p.Evaluate(release(t, "0.8.5"), baseMs+20*day))
}

func TestPolicyEvaluateMinimumReleaseNeverOlderLine(t *testing.T) {
	t.Parallel()

	// 0.9 is still valid, yet a 0.10 signer refused for its patch is pointed
	// at its own line, never down to 0.9.0.
	p := fixturePolicy()
	refused := release(t, "0.10.0")
	got := p.Evaluate(refused, baseMs+16*day)
	require.False(t, got.Admitted)
	require.Equal(t, support.ReasonPatchRequired, got.Reason)
	require.Equal(t, release(t, "0.10.2"), got.MinimumRelease)
	require.Equal(t, 0, got.MinimumRelease.Line().Compare(refused.Line()))
}

func TestPolicyEvaluateEmptyPolicy(t *testing.T) {
	t.Parallel()

	got := (&support.Policy{}).Evaluate(release(t, "0.10.0"), baseMs)
	require.Equal(t, support.Verdict{Reason: support.ReasonLineUnknown}, got)
}

func ExamplePolicy_Evaluate() {
	p := fixturePolicy()

	r, _ := support.ParseRelease("0.10.1")
	v := p.Evaluate(r, baseMs+15*day)
	fmt.Println(v.Admitted, v.Reason, v.MinimumRelease)
	// Output: false patch_required 0.10.2
}

// gridPolicies are the policies the evaluation grid runs over: the fixture,
// its newest line alone, the fixture with a third line after a gap, and a
// policy whose oldest line is 0.0 with a mandatory patch.
func gridPolicies() map[string]*support.Policy {
	single := fixturePolicy()
	single.Lines = single.Lines[1:]

	gap := fixturePolicy()
	gap.Lines[1].SupportedUntilUnixMs = baseMs + 40*day
	gap.Lines = append(gap.Lines, support.PolicyLine{
		Line:                   support.Line{Major: 1, Minor: 1},
		LatestPatch:            4,
		ReleasedAtUnixMs:       baseMs + 18*day,
		MinimumPatch:           1,
		MinimumPatchFromUnixMs: baseMs + 30*day,
	})

	zero := fixturePolicy()
	zero.Lines[0] = support.PolicyLine{
		Line:                   support.Line{Major: 0, Minor: 0},
		LatestPatch:            2,
		ReleasedAtUnixMs:       baseMs,
		SupportedUntilUnixMs:   baseMs + 20*day,
		MinimumPatch:           2,
		MinimumPatchFromUnixMs: baseMs + 5*day,
	}

	return map[string]*support.Policy{"fixture": fixturePolicy(), "single": single, "gap": gap, "zero": zero}
}

// gridReleases are releases on, between, below and above the lines of
// every grid policy, each with patches below, at and above the line's
// minimum and latest patch.
func gridReleases() []support.Release {
	lines := []support.Line{
		{Major: 0, Minor: 0}, {Major: 0, Minor: 8}, {Major: 0, Minor: 9}, {Major: 0, Minor: 10},
		{Major: 0, Minor: 11}, {Major: 1, Minor: 0}, {Major: 1, Minor: 1}, {Major: 1, Minor: 2},
	}

	const patches = 6

	releases := make([]support.Release, 0, len(lines)*patches)

	for _, line := range lines {
		for patch := range uint64(patches) {
			releases = append(releases, support.Release{Major: line.Major, Minor: line.Minor, Patch: patch})
		}
	}

	return releases
}

// gridTimes are the moments one millisecond before, at and after each
// deadline and enforcement time of p, and the issue time.
func gridTimes(p *support.Policy) []int64 {
	times := []int64{p.IssuedAtUnixMs}

	for _, line := range p.Lines {
		for _, moment := range []int64{line.SupportedUntilUnixMs, line.MinimumPatchFromUnixMs} {
			if moment != 0 {
				times = append(times, moment-1, moment, moment+1)
			}
		}
	}

	return times
}

func TestPolicyEvaluateGrid(t *testing.T) {
	t.Parallel()

	for name, p := range gridPolicies() {
		require.NoError(t, p.Validate(), name)

		for _, evaluated := range gridReleases() {
			for _, now := range gridTimes(p) {
				got := p.Evaluate(evaluated, now)
				where := fmt.Sprintf("%s: %s at %d", name, evaluated, now)

				if !got.Admitted {
					require.NotEqual(t, support.Release{}, got.MinimumRelease, where)
					require.NoError(t, got.MinimumRelease.Validate(), where)
					require.GreaterOrEqual(t, got.MinimumRelease.Line().Compare(evaluated.Line()), 0, where)
					require.Contains(t, []support.Reason{
						support.ReasonLineUnknown, support.ReasonLineExpired, support.ReasonPatchRequired,
					}, got.Reason, where)

					continue
				}

				// An admitted status carries a reason only for a pending
				// mandatory patch.
				if got.Status.UpdateRequired {
					require.Equal(t, support.ReasonPatchRequired, got.Status.Reason, where)
				} else {
					require.Equal(t, support.ReasonNone, got.Status.Reason, where)
				}
			}
		}
	}
}
