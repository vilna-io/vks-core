package accessrule_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/canonical"
)

// The hash must not depend on the order the caller happened to supply members
// in: hub and signer build the rule from different sources.
func TestHashIsOrderIndependent(t *testing.T) {
	t.Parallel()

	a := uuid.MustParse("019d0000-0000-7000-8000-000000000001")
	b := uuid.MustParse("019d0000-0000-7000-8000-000000000002")
	c := uuid.MustParse("019d0000-0000-7000-8000-000000000003")
	one := accessrule.Rule{Required: []uuid.UUID{a}, Optional: []uuid.UUID{b, c}, Threshold: 1}
	two := accessrule.Rule{Required: []uuid.UUID{a}, Optional: []uuid.UUID{c, b}, Threshold: 1}
	require.Equal(t, two.Hash(), one.Hash(),
		"reordering Optional changed the hash:\n %s\n %s", one.Hash(), two.Hash())
}

// But a genuinely different rule must hash differently.
func TestHashDistinguishesThreshold(t *testing.T) {
	t.Parallel()

	a := uuid.MustParse("019d0000-0000-7000-8000-000000000001")
	b := uuid.MustParse("019d0000-0000-7000-8000-000000000002")
	c := uuid.MustParse("019d0000-0000-7000-8000-000000000003")
	one := accessrule.Rule{Required: []uuid.UUID{a}, Optional: []uuid.UUID{b, c}, Threshold: 1}
	two := accessrule.Rule{Required: []uuid.UUID{a}, Optional: []uuid.UUID{b, c}, Threshold: 2}
	require.NotEqual(t, two.Hash(), one.Hash(),
		"K=1 and K=2 hashed the same")
}

// Swapping which signer is required must change the hash, even though the
// member set is identical.
func TestHashDistinguishesRequiredFromOptional(t *testing.T) {
	t.Parallel()

	a := uuid.MustParse("019d0000-0000-7000-8000-000000000001")
	b := uuid.MustParse("019d0000-0000-7000-8000-000000000002")
	c := uuid.MustParse("019d0000-0000-7000-8000-000000000003")
	one := accessrule.Rule{Required: []uuid.UUID{a}, Optional: []uuid.UUID{b, c}, Threshold: 1}
	two := accessrule.Rule{Required: []uuid.UUID{b}, Optional: []uuid.UUID{a, c}, Threshold: 1}
	require.NotEqual(t, two.Hash(), one.Hash(),
		"moving the mandatory participant did not change the hash")
}

type accessRuleVectorFile struct {
	Note           string            `json:"note"`
	Rule           accessRuleVecRule `json:"rule"`
	CanonicalHex   string            `json:"canonical_hex"`
	Hash           string            `json:"hash"`
	MinimalQuorums [][]string        `json:"minimal_quorums"`
}

type accessRuleVecRule struct {
	Required  []string `json:"required"`
	Optional  []string `json:"optional"`
	Threshold int      `json:"threshold"`
}

func parseUUIDs(t *testing.T, raw []string) []uuid.UUID {
	t.Helper()

	out := make([]uuid.UUID, len(raw))

	for i, s := range raw {
		id, err := uuid.Parse(s)
		require.NoError(t, err,
			"parsing UUID %q: %v", s, err)

		out[i] = id
	}

	return out
}

// TestVectorFileReproducesTheEncoding reads testdata/vectors/accessrule.json,
// rebuilds the demo rule from its recorded fields and checks the recorded
// canonical_hex, hash and minimal_quorums against what this package produces.
// Without this test the vector file is a comment nobody checks, not a check.
func TestVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/accessrule.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file accessRuleVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)
	require.NotEmpty(t, file.MinimalQuorums,
		"vector file has no minimal quorums")

	rule := accessrule.Rule{
		Required:  parseUUIDs(t, file.Rule.Required),
		Optional:  parseUUIDs(t, file.Rule.Optional),
		Threshold: file.Rule.Threshold,
	}

	gotCanonical := rule.Canonical()
	require.Equal(t, file.CanonicalHex, hex.EncodeToString(gotCanonical),
		"canonical mismatch\n got %s\nwant %s", hex.EncodeToString(gotCanonical), file.CanonicalHex)

	gotHash := rule.Hash()
	require.Equal(t, file.Hash, gotHash,
		"hash mismatch\n got %s\nwant %s", gotHash, file.Hash)

	gotQuorums, err := rule.MinimalQuorums()
	require.NoError(t, err,
		"MinimalQuorums: %v", err)
	require.Len(t, gotQuorums, len(file.MinimalQuorums),
		"quorum count = %d, want %d", len(gotQuorums), len(file.MinimalQuorums))

	for i, wantQuorum := range file.MinimalQuorums {
		want := parseUUIDs(t, wantQuorum)
		require.Len(t, gotQuorums[i], len(want),
			"quorum %d: member count = %d, want %d", i, len(gotQuorums[i]), len(want))

		for j, id := range want {
			require.Equal(t, id, gotQuorums[i][j],
				"quorum %d member %d = %s, want %s", i, j, gotQuorums[i][j], id)
		}
	}
}

// TestDecodeReversesTheVectorEncoding decodes the exact canonical bytes the
// vector file records and checks that what comes back is the rule the file
// describes. The vector is the only encoding of this rule anybody has
// independently checked, so it is the right input to prove the reader
// against: a decoder tested only against its own encoder proves the pair
// self-consistent, not correct.
func TestDecodeReversesTheVectorEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/accessrule.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file accessRuleVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)

	canonicalBytes, err := hex.DecodeString(file.CanonicalHex)
	require.NoError(t, err,
		"decoding canonical_hex: %v", err)

	got, err := accessrule.Decode(canonicalBytes)
	require.NoError(t, err,
		"Decode: %v", err)

	want := accessrule.Rule{
		Required:  parseUUIDs(t, file.Rule.Required),
		Optional:  parseUUIDs(t, file.Rule.Optional),
		Threshold: file.Rule.Threshold,
	}
	require.True(t, reflect.DeepEqual(got, want),
		"Decode produced %+v, want %+v", got, want)
	require.Equal(t, file.Hash, got.Hash(),
		"the decoded rule hashes to %s, want %s", got.Hash(), file.Hash)
}

// rule builds a Rule from its three parts, so the table below fits one case
// to a line.
func rule(required, optional []uuid.UUID, threshold int) accessrule.Rule {
	return accessrule.Rule{Required: required, Optional: optional, Threshold: threshold}
}

// TestDecodeRoundTripsEveryShape checks the property Decode's doc comment
// states, on shapes the vector does not cover: the bytes survive, and the
// value survives too whenever the rule was already in canonical order.
func TestDecodeRoundTripsEveryShape(t *testing.T) {
	t.Parallel()

	owner := uuid.MustParse("019d0000-0000-7000-8000-000000000001")
	limits := uuid.MustParse("019d0000-0000-7000-8000-000000000002")
	manager := uuid.MustParse("019d0000-0000-7000-8000-000000000003")

	cases := map[string]struct {
		rule      accessrule.Rule
		canonical bool // already in canonical order, so the value round-trips too
	}{
		"the demo rule": {
			rule:      rule([]uuid.UUID{owner}, []uuid.UUID{limits, manager}, 1),
			canonical: true,
		},
		"no optional signers at all": {
			rule:      rule([]uuid.UUID{owner, limits}, nil, 0),
			canonical: true,
		},
		"no required signers at all": {
			rule:      rule(nil, []uuid.UUID{owner, limits, manager}, 2),
			canonical: true,
		},
		"threshold equal to the whole optional set": {
			rule:      rule([]uuid.UUID{owner}, []uuid.UUID{limits, manager}, 2),
			canonical: true,
		},
		"members supplied in reverse order": {
			rule:      rule([]uuid.UUID{owner}, []uuid.UUID{manager, limits}, 1),
			canonical: false,
		},
		"the empty rule": {
			rule:      rule(nil, nil, 0),
			canonical: true,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			encoded := tc.rule.Canonical()

			got, err := accessrule.Decode(encoded)
			require.NoError(t, err,
				"Decode: %v", err)
			require.True(t, bytes.Equal(got.Canonical(), encoded),
				"re-encoding the decoded rule did not reproduce the bytes it came from")
			require.False(t, tc.canonical && !reflect.DeepEqual(got, tc.rule),
				"Decode produced %+v, want %+v", got, tc.rule)
		})
	}
}

// TestDecodeRejectsMalformedInput feeds Decode shapes no encoder of ours
// produces. Every one must come back as an error with a code, and none may
// panic: the bytes arrive from an untrusted hub.
func TestDecodeRejectsMalformedInput(t *testing.T) {
	t.Parallel()

	valid := accessrule.Rule{
		Required:  []uuid.UUID{uuid.MustParse("019d0000-0000-7000-8000-000000000001")},
		Optional:  []uuid.UUID{uuid.MustParse("019d0000-0000-7000-8000-000000000002")},
		Threshold: 1,
	}.Canonical()

	cases := map[string][]byte{
		"empty input":     {},
		"trailing bytes":  append(bytes.Clone(valid), 0x00),
		"truncated whole": valid[:len(valid)-1],
		"a signer id that is not sixteen bytes": canonical.New().
			Uint64(1).
			Repeated(1, func(_ int, sub *canonical.Encoder) { sub.Bytes([]byte{0x01, 0x02}) }).
			Uint64(1).
			Repeated(0, func(_ int, _ *canonical.Encoder) {}).
			Finish(),
		"a threshold no int can hold": canonical.New().
			Uint64(1).
			Repeated(0, func(_ int, _ *canonical.Encoder) {}).
			Uint64(math.MaxUint64).
			Repeated(0, func(_ int, _ *canonical.Encoder) {}).
			Finish(),
		"an encoding version nobody wrote": canonical.New().
			Uint64(2).
			Repeated(0, func(_ int, _ *canonical.Encoder) {}).
			Uint64(0).
			Repeated(0, func(_ int, _ *canonical.Encoder) {}).
			Finish(),
		"the fields in the wrong order": canonical.New().
			Repeated(0, func(_ int, _ *canonical.Encoder) {}).
			Uint64(1).
			Uint64(0).
			Repeated(0, func(_ int, _ *canonical.Encoder) {}).
			Finish(),
	}

	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := accessrule.Decode(input)
			require.Error(t, err,
				"Decode accepted an encoding no encoder of ours produces")
			require.ErrorIs(t, err, accessrule.ErrMalformed)
		})
	}
}

// TestDecodeNeverPanicsOnAnyPrefix walks every prefix of a valid encoding.
// The named cases above are shapes somebody thought of; this one is the
// claim Decode's doc comment actually makes -- that nothing in it panics --
// checked against every truncation point rather than a chosen few.
func TestDecodeNeverPanicsOnAnyPrefix(t *testing.T) {
	t.Parallel()

	valid := accessrule.Rule{
		Required:  []uuid.UUID{uuid.MustParse("019d0000-0000-7000-8000-000000000001")},
		Optional:  []uuid.UUID{uuid.MustParse("019d0000-0000-7000-8000-000000000002")},
		Threshold: 1,
	}.Canonical()

	for i := range valid {
		_, err := accessrule.Decode(valid[:i])
		require.Error(t, err,
			"Decode accepted a %d-byte prefix of a %d-byte encoding", i, len(valid))
	}
}
