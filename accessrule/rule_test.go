package accessrule_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/accessrule"
)

func ids(n int) []uuid.UUID {
	out := make([]uuid.UUID, n)
	for i := range out {
		out[i] = uuid.Must(uuid.NewV7())
	}

	return out
}

func TestValidateRejects(t *testing.T) {
	t.Parallel()

	p := ids(3)

	cases := []struct {
		name string
		rule accessrule.Rule
		all  []uuid.UUID
	}{
		{
			name: "too few participants",
			rule: accessrule.Rule{Required: p[:1]},
			all:  p[:1],
		},
		{
			name: "required and optional overlap",
			rule: accessrule.Rule{Required: p[:1], Optional: p[:2], Threshold: 1},
			all:  p,
		},
		{
			name: "threshold above optional count",
			rule: accessrule.Rule{Required: p[:1], Optional: p[1:], Threshold: 3},
			all:  p,
		},
		{
			name: "optional present but threshold zero",
			rule: accessrule.Rule{Required: p[:1], Optional: p[1:], Threshold: 0},
			all:  p,
		},
		{
			name: "empty authorized quorum",
			rule: accessrule.Rule{},
			all:  p,
		},
		{
			name: "participant not covered by the rule",
			rule: accessrule.Rule{Required: p[:1], Optional: p[1:2], Threshold: 1},
			all:  p,
		},
		{
			name: "duplicate signer id",
			rule: accessrule.Rule{Required: []uuid.UUID{p[0], p[0]}, Optional: p[1:], Threshold: 1},
			all:  p,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			err := c.rule.Validate(c.all)
			require.Error(t, err,
				"want error, got nil")

			require.ErrorIs(t, err, accessrule.ErrRuleInvalid)
		})
	}
}

func TestValidateAcceptsTheDemoRule(t *testing.T) {
	t.Parallel()

	p := ids(3)
	r := accessrule.Rule{Required: p[:1], Optional: p[1:], Threshold: 1}
	err := r.Validate(p)
	require.NoError(t, err,
		"owner AND 1-of(limits, manager) rejected: %v", err)
}
