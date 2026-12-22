package artifacts_test

import (
	"maps"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// requirePart asserts that err is a *LineageError found by part at index.
func requirePart(t *testing.T, err error, part artifacts.LineagePart, index int) {
	t.Helper()

	var le *artifacts.LineageError
	require.ErrorAs(t, err, &le, "%v", err)
	require.Equal(t, part, le.Part, "%v", err)
	require.Equal(t, index, le.Index, "%v", err)
}

// reaccept replaces entry i of entries, a copy, with version accepted by all its
// holders.
func reaccept(
	t *testing.T, entries []artifacts.LineageEntry, i int, version artifacts.VaultManifest,
	keys map[uuid.UUID]identity.PrivateKey,
) []artifacts.LineageEntry {
	t.Helper()

	out := slices.Clone(entries)
	out[i] = artifacts.LineageEntry{Manifest: version, Acceptances: acceptAll(t, version, keys)}

	return out
}

func TestVerifyLineageAcceptsChainsFromBothRoots(t *testing.T) {
	t.Parallel()

	entries, _ := demoLineage(t, 3)
	require.NoError(t, artifacts.VerifyLineage(entries))

	root, _ := demoLineage(t, 0)
	require.NoError(t, artifacts.VerifyLineage(root), "a created version on its own is a lineage")

	f1, _ := format1Lineage(t, 2)
	require.NoError(t, artifacts.VerifyLineage(f1))
	require.Empty(t, f1[0].Acceptances)

	f1Root, _ := format1Lineage(t, 0)
	require.NoError(t, artifacts.VerifyLineage(f1Root), "a layout-1 manifest on its own is a lineage")
}

func TestVerifyLineageAcceptsTheLongestLineage(t *testing.T) {
	t.Parallel()

	entries, _ := demoLineage(t, artifacts.MaxLineageLength-1)
	require.Len(t, entries, artifacts.MaxLineageLength)
	require.NoError(t, artifacts.VerifyLineage(entries))
}

func TestVerifyLineageContinuity(t *testing.T) {
	t.Parallel()

	entries, keys := demoLineage(t, 2)

	sibling := replaceSeats(t, entries[0].Manifest, map[string]byte{demoSeat(2): 0x51})
	underSibling := entries[2].Manifest
	underSibling.PreviousVaultHash = sibling.Hash()

	gap := entries[2].Manifest
	gap.Sequence = 3

	otherVault := entries[1].Manifest
	otherVault.VaultID = uuid.MustParse("019d0000-0000-7000-8000-0000000000f1")

	invalid := entries[1].Manifest
	invalid.ExpiresAtUnixMs = invalid.CreatedAtUnixMs

	f1, f1Keys := format1Lineage(t, 1)
	f1WithAcceptance := slices.Clone(f1)
	f1WithAcceptance[0].Acceptances = []artifacts.SignedVaultDecision{
		signedDecision(t, f1[0].Manifest, demoOwnerID(), f1Keys[demoOwnerID()], artifacts.DecisionAccepted),
	}

	tooLong, _ := demoLineage(t, artifacts.MaxLineageLength-1)
	tooLong = append(tooLong, tooLong[len(tooLong)-1])

	cases := []struct {
		name    string
		entries []artifacts.LineageEntry
		index   int
	}{
		{name: "an empty list", entries: nil, index: -1},
		{name: "more versions than the lineage limit", entries: tooLong, index: -1},
		{name: "an invalid manifest", entries: reaccept(t, entries, 1, invalid, keys), index: 1},
		{name: "a sequence gap", entries: reaccept(t, entries, 2, gap, keys), index: 2},
		{name: "a version under a sibling", entries: reaccept(t, entries, 2, underSibling, keys), index: 2},
		{name: "a replacement as the root", entries: entries[1:], index: 0},
		{
			name:    "a layout-1 manifest after the root",
			entries: append(slices.Clone(entries[:1]), artifacts.LineageEntry{Manifest: demoVault(), Acceptances: nil}),
			index:   1,
		},
		{name: "a layout-1 root carrying an acceptance", entries: f1WithAcceptance, index: 0},
		{name: "another vault", entries: reaccept(t, entries, 1, otherVault, keys), index: 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := artifacts.VerifyLineage(tc.entries)
			requirePart(t, err, artifacts.LineagePartContinuity, tc.index)
			require.ErrorIs(t, err, artifacts.ErrInvalid)
		})
	}
}

func TestVerifyLineageAcceptances(t *testing.T) {
	t.Parallel()

	entries, keys := demoLineage(t, 2)
	version := entries[1].Manifest
	accepted := entries[1].Acceptances
	require.Len(t, accepted, 3)

	stranger, strangerKey := newHolder(t, 0x7a)
	other := entries[2].Manifest

	with := func(decisions ...artifacts.SignedVaultDecision) []artifacts.SignedVaultDecision { return decisions }
	replaced := func(i int, d artifacts.SignedVaultDecision) []artifacts.SignedVaultDecision {
		out := slices.Clone(accepted)
		out[i] = d

		return out
	}

	signerOf := func(i int) uuid.UUID { return accepted[i].Acceptance.SignerID }

	corrupted := *accepted[0].Acceptance
	corrupted.IdentitySignature = slices.Clone(corrupted.IdentitySignature)
	corrupted.IdentitySignature[0] ^= 0xff

	_, wrongKey := keypairFromSeed(t, 0x7b)

	cases := []struct {
		name      string
		decisions []artifacts.SignedVaultDecision
		signature bool
	}{
		{name: "a participant's acceptance missing", decisions: with(accepted[0], accepted[2])},
		{name: "no acceptances", decisions: nil},
		{
			name: "a rejection instead of an acceptance",
			decisions: replaced(
				1,
				signedDecision(t, version, signerOf(1), keys[signerOf(1)], artifacts.DecisionRejected),
			),
		},
		{
			name: "an acceptance of another version",
			decisions: replaced(
				1,
				signedDecision(t, other, signerOf(1), keys[signerOf(1)], artifacts.DecisionAccepted),
			),
		},
		{
			name:      "an identity key the manifest does not name",
			decisions: replaced(1, signedDecision(t, version, signerOf(1), wrongKey, artifacts.DecisionAccepted)),
			signature: true,
		},
		{
			name: "a corrupted signature",
			decisions: replaced(0, artifacts.SignedVaultDecision{
				Acceptance: &corrupted, IdentityPublicKey: accepted[0].IdentityPublicKey,
			}),
			signature: true,
		},
		{name: "two acceptances by one signer", decisions: with(accepted[0], accepted[1], accepted[1], accepted[2])},
		{name: "one signer accepting in another's place", decisions: with(accepted[0], accepted[1], accepted[1])},
		{
			name: "an acceptance by a non-participant",
			decisions: replaced(
				2,
				signedDecision(t, version, stranger.SignerID, strangerKey, artifacts.DecisionAccepted),
			),
		},
		{name: "acceptances out of order", decisions: with(accepted[1], accepted[0], accepted[2])},
		{
			name: "a nil acceptance",
			decisions: replaced(
				0,
				artifacts.SignedVaultDecision{Acceptance: nil, IdentityPublicKey: accepted[0].IdentityPublicKey},
			),
		},
		{
			name: "a nil identity key",
			decisions: replaced(
				0,
				artifacts.SignedVaultDecision{Acceptance: accepted[0].Acceptance, IdentityPublicKey: nil},
			),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain := slices.Clone(entries)
			chain[1] = artifacts.LineageEntry{Manifest: version, Acceptances: tc.decisions}

			err := artifacts.VerifyLineage(chain)
			requirePart(t, err, artifacts.LineagePartAcceptances, 1)
			require.Error(t, chain[1].VerifyAcceptances())

			if tc.signature {
				require.ErrorIs(t, err, artifacts.ErrSignatureInvalid)
			} else {
				require.ErrorIs(t, err, artifacts.ErrInvalid)
			}
		})
	}
}

func TestVerifyLineageInvariants(t *testing.T) {
	t.Parallel()

	entries, keys := demoLineage(t, 2)

	reshaped := entries[2].Manifest
	reshaped.AccessRule.Threshold = 2
	require.NoError(t, reshaped.Validate())

	chain := reaccept(t, entries, 2, reshaped, keys)
	err := artifacts.VerifyLineage(chain)
	requirePart(t, err, artifacts.LineagePartInvariants, 2)
	requireRule(t, err, artifacts.SuccessorShapeChanged)
	require.NoError(t, chain[2].VerifyAcceptances(), "every holder accepted it: the successor rules are the guard")
}

func TestVerifyLineageRefusesAReturningFormerHolder(t *testing.T) {
	t.Parallel()

	// The limits seat passes from the demo limits signer to 0x41 at depth 1,
	// the manager seat to 0x42 at depth 2, and the demo limits signer
	// returns at depth 3.
	for _, seat := range []string{demoSeat(2), demoSeat(3)} { // its own former seat, then another one
		chain := returningHolderChainOn(t, seat).entries
		requirePart(t, artifacts.VerifyLineage(chain), artifacts.LineagePartFreshness, 3)

		// Continuity, acceptances and invariants all pass on this chain:
		// freshness is the only guard.
		require.NoError(t, artifacts.VerifyLineage(chain[:3]))

		for i := 1; i < len(chain); i++ {
			require.NoError(t, artifacts.CheckSuccessor(chain[i-1].Manifest, chain[i].Manifest))
		}

		require.NoError(t, chain[3].VerifyAcceptances())
	}
}

func TestVerifyLineageRefusesAFormerSignerWithNewKeys(t *testing.T) {
	t.Parallel()

	entries, keys := demoLineage(t, 2)

	// The demo limits signer, removed at depth 1, returns at depth 3 under
	// its old signer id but with keys no version has seen.
	rekeyed, priv := newHolder(t, 0x7c)
	rekeyed.SignerID = demoLimitsID()

	localKeys := maps.Clone(keys)
	localKeys[demoLimitsID()] = priv

	third := replaceWith(t, entries[2].Manifest, demoSeat(2), rekeyed)
	require.NoError(t, artifacts.CheckSuccessor(entries[2].Manifest, third), "the neighbour check alone passes")

	chain := append(slices.Clone(entries),
		artifacts.LineageEntry{Manifest: third, Acceptances: acceptAll(t, third, localKeys)})
	requirePart(t, artifacts.VerifyLineage(chain), artifacts.LineagePartFreshness, 3)
}

// TestLineageFreshnessOnItsOwn covers what the freshness part decides when
// it runs without the successor check before it: only a holder unchanged in
// signer id and both keys on the same seat is exempt.
func TestLineageFreshnessOnItsOwn(t *testing.T) {
	t.Parallel()

	entries, _ := demoLineage(t, 1)
	require.NoError(t, artifacts.CheckLineageFreshness(entries))

	f1, _ := format1Lineage(t, 2)
	require.NoError(t, artifacts.CheckLineageFreshness(f1), "derived seats of a layout-1 root are matched")

	owner := entries[1].Manifest.Participants[0]
	require.Equal(t, demoOwnerID(), owner.SignerID)

	newKey, _ := newHolder(t, 0x7d)
	rekeyed := owner
	rekeyed.IdentityKeyFingerprint = newKey.IdentityKeyFingerprint

	moved := entries[1].Manifest
	moved.Participants = slices.Clone(moved.Participants)
	moved.Participants[0].Seat = demoSeat(9)

	for name, next := range map[string]artifacts.VaultManifest{
		"a kept signer id with a new key": replaceWith(t, entries[1].Manifest, demoSeat(1), rekeyed),
		"a holder on another seat":        moved,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			chain := append(slices.Clone(entries), artifacts.LineageEntry{Manifest: next, Acceptances: nil})
			requirePart(t, artifacts.CheckLineageFreshness(chain), artifacts.LineagePartFreshness, 2)
		})
	}
}

func TestVerifyLineageRefusesAFormerHolderReturningToALayout1Vault(t *testing.T) {
	t.Parallel()

	entries, keys := format1Lineage(t, 2)
	former := demoVault().Participants[1]
	require.Equal(t, demoLimitsID(), former.SignerID)

	third := replaceWith(t, entries[2].Manifest, artifacts.PartyName(demoLimitsID()), former)
	require.NoError(t, artifacts.CheckSuccessor(entries[2].Manifest, third))

	chain := append(
		slices.Clone(entries),
		artifacts.LineageEntry{Manifest: third, Acceptances: acceptAll(t, third, keys)},
	)
	requirePart(t, artifacts.VerifyLineage(chain), artifacts.LineagePartFreshness, 3)
}

func TestVerifyLineageRefusesAReusedFingerprint(t *testing.T) {
	t.Parallel()

	entries, keys := demoLineage(t, 1)
	limits := demoVaultV2().Participants[1]

	_, limitsKey := keypairFromSeed(t, demoLimitsSeed)

	// Each case gives the newcomer at depth 2 a key of the holder depth 1
	// removed, with the identity private key that matches the newcomer's
	// identity fingerprint, so the version is accepted by all its holders.
	cases := map[string]func(*artifacts.Participant, *identity.PrivateKey){
		"an earlier encryption key": func(p *artifacts.Participant, _ *identity.PrivateKey) {
			p.EncryptionKeyFingerprint = limits.EncryptionKeyFingerprint
		},
		"an earlier identity key as an encryption key": func(p *artifacts.Participant, _ *identity.PrivateKey) {
			p.EncryptionKeyFingerprint = limits.IdentityKeyFingerprint
		},
		"an earlier identity key": func(p *artifacts.Participant, priv *identity.PrivateKey) {
			p.IdentityKeyFingerprint = limits.IdentityKeyFingerprint
			*priv = limitsKey
		},
	}

	for name, reuse := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			newcomer, priv := newHolder(t, 0x50)
			reuse(&newcomer, &priv)

			localKeys := maps.Clone(keys)

			localKeys[newcomer.SignerID] = priv

			second := replaceWith(t, entries[1].Manifest, demoSeat(3), newcomer)
			require.NoError(
				t,
				artifacts.CheckSuccessor(entries[1].Manifest, second),
				"the neighbour check alone passes",
			)

			chain := append(slices.Clone(entries),
				artifacts.LineageEntry{Manifest: second, Acceptances: acceptAll(t, second, localKeys)})
			requirePart(t, artifacts.VerifyLineage(chain), artifacts.LineagePartFreshness, 2)
		})
	}
}

func TestVerifyLineageErrorsNameTheirEntryAndPart(t *testing.T) {
	t.Parallel()

	err := artifacts.VerifyLineage(nil)

	var le *artifacts.LineageError
	require.ErrorAs(t, err, &le)
	require.Contains(t, err.Error(), string(artifacts.LineagePartContinuity))
	require.ErrorIs(t, err, artifacts.ErrInvalid)
	require.NotErrorIs(t, err, artifacts.ErrSignatureInvalid)
}

func TestLineageEntryCanonicalRoundTrips(t *testing.T) {
	t.Parallel()

	entries, _ := demoLineage(t, 1)
	f1, _ := format1Lineage(t, 0)

	for _, entry := range []artifacts.LineageEntry{entries[0], entries[1], f1[0]} {
		raw := entry.Canonical()

		decoded, err := artifacts.DecodeLineageEntry(raw)
		require.NoError(t, err)
		require.Equal(t, raw, decoded.Canonical())
		require.Equal(t, entry, *decoded, "a valid entry has one value as well as one encoding")
	}

	shuffled := entries[1]
	shuffled.Acceptances = slices.Clone(shuffled.Acceptances)
	slices.Reverse(shuffled.Acceptances)
	require.Equal(t, entries[1].Canonical(), shuffled.Canonical(), "acceptances encode sorted by signer id")
	require.NotEqual(t, entries[1].Acceptances, shuffled.Acceptances, "Canonical sorts a copy")
}

func TestDecodeLineageEntryReturnsOwnedCopies(t *testing.T) {
	t.Parallel()

	entries, _ := demoLineage(t, 0)
	raw := entries[0].Canonical()

	decoded, err := artifacts.DecodeLineageEntry(raw)
	require.NoError(t, err)

	want := decoded.Canonical()
	for i := range raw {
		raw[i] ^= 0xff
	}

	require.Equal(t, want, decoded.Canonical())
}

func TestLineageEntryCanonicalIsTotalOnANilDecision(t *testing.T) {
	t.Parallel()

	entries, _ := demoLineage(t, 0)
	entry := entries[0]
	entry.Acceptances = slices.Clone(entry.Acceptances)
	entry.Acceptances[1].Acceptance = nil

	var raw []byte

	require.NotPanics(t, func() { raw = entry.Canonical() })

	_, err := artifacts.DecodeLineageEntry(raw)
	require.ErrorIs(t, err, artifacts.ErrInvalid)
	require.Error(t, entry.VerifyAcceptances())
}

// encodeEntry writes a lineage entry by hand, with the decision elements in
// the order given and each element's fields as given, so a test can produce
// what Canonical never would.
func encodeEntry(m artifacts.VaultManifest, elements ...[]byte) []byte {
	return canonical.New().
		Nested(m.Canonical()).
		Repeated(len(elements), func(i int, sub *canonical.Encoder) { sub.Nested(elements[i]) }).
		Finish()
}

func encodeDecision(d artifacts.SignedVaultDecision) []byte {
	return canonical.New().
		Bytes(d.Acceptance.Canonical()).
		Bytes(d.Acceptance.IdentitySignature).
		Bytes(d.IdentityPublicKey).
		Finish()
}

func TestDecodeLineageEntryRejects(t *testing.T) {
	t.Parallel()

	entries, _ := demoLineage(t, 0)
	entry := entries[0]
	decisions := entry.Acceptances

	twoFields := canonical.New().
		Bytes(decisions[0].Acceptance.Canonical()).
		Bytes(decisions[0].Acceptance.IdentitySignature).
		Finish()

	cases := map[string][]byte{
		"trailing bytes":       append(entry.Canonical(), 0),
		"a two-field decision": encodeEntry(entry.Manifest, twoFields),
		"decisions not ascending by signer id": encodeEntry(entry.Manifest,
			encodeDecision(decisions[1]), encodeDecision(decisions[0]), encodeDecision(decisions[2])),
		"a repeated signer id": encodeEntry(entry.Manifest,
			encodeDecision(decisions[0]), encodeDecision(decisions[0]), encodeDecision(decisions[1])),
		"an empty acceptance": encodeEntry(entry.Manifest,
			canonical.New().Bytes(nil).Bytes(nil).Bytes(nil).Finish()),
		"a malformed manifest": canonical.New().Nested([]byte{1}).Repeated(0, nil).Finish(),
	}

	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := artifacts.DecodeLineageEntry(raw)
			require.ErrorIs(t, err, artifacts.ErrInvalid)
		})
	}

	require.NotNil(t, encodeEntry(entry.Manifest, encodeDecision(decisions[0])))
	_, err := artifacts.DecodeLineageEntry(encodeEntry(entry.Manifest, encodeDecision(decisions[0])))
	require.NoError(t, err, "the hand encoding matches Canonical")
}

func TestVerifyVaultDecisionVerifiesARejection(t *testing.T) {
	t.Parallel()

	version := demoVaultV2()
	keys := demoSignerPrivateKeys(t)
	rejection := signedDecision(t, version, demoManagerID(), keys[demoManagerID()], artifacts.DecisionRejected)

	require.NoError(t, artifacts.VerifyVaultDecision(version, rejection))
	require.Equal(t, artifacts.DecisionRejected, rejection.Acceptance.Decision)

	require.ErrorIs(t, artifacts.VerifyVaultDecision(version, artifacts.SignedVaultDecision{
		Acceptance: nil, IdentityPublicKey: rejection.IdentityPublicKey,
	}), artifacts.ErrInvalid)
}

func TestVerifyVaultDecisionRefuses(t *testing.T) {
	t.Parallel()

	version := demoVaultV2()
	keys := demoSignerPrivateKeys(t)
	manager := demoManagerID()
	valid := signedDecision(t, version, manager, keys[manager], artifacts.DecisionAccepted)

	undecided, err := artifacts.NewVaultAcceptance(keys[manager], version.Hash(), manager, "abstained",
		version.CreatedAtUnixMs+1)
	require.NoError(t, err)

	otherLayout := *valid.Acceptance
	otherLayout.Version = artifacts.VaultAcceptanceVersion + 1

	stranger, strangerKey := newHolder(t, 0x7e)

	cases := []struct {
		name     string
		decision artifacts.SignedVaultDecision
		want     error
		detail   string
	}{
		{
			name:     "a decision that is neither accepted nor rejected",
			decision: artifacts.SignedVaultDecision{Acceptance: undecided, IdentityPublicKey: valid.IdentityPublicKey},
			want:     artifacts.ErrInvalid,
			detail:   "decision",
		},
		{
			name: "another acceptance layout",
			decision: artifacts.SignedVaultDecision{
				Acceptance:        &otherLayout,
				IdentityPublicKey: valid.IdentityPublicKey,
			},
			want:   artifacts.ErrUnsupported,
			detail: "version",
		},
		{
			name:     "a signer that is not a participant",
			decision: signedDecision(t, version, stranger.SignerID, strangerKey, artifacts.DecisionAccepted),
			want:     artifacts.ErrInvalid,
			detail:   "not a participant",
		},
		{
			name: "a well-formed identity key that is not the one the version records",
			decision: artifacts.SignedVaultDecision{
				Acceptance: valid.Acceptance, IdentityPublicKey: publicOf(t, strangerKey),
			},
			want:   artifacts.ErrSignatureInvalid,
			detail: "not the one the vault version records",
		},
		{
			name: "a malformed identity key",
			decision: artifacts.SignedVaultDecision{
				Acceptance: valid.Acceptance, IdentityPublicKey: valid.IdentityPublicKey[:31],
			},
			want:   identity.ErrKeyMalformed,
			detail: "identity public key",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := artifacts.VerifyVaultDecision(version, tc.decision)
			require.ErrorIs(t, err, tc.want)
			require.ErrorContains(t, err, tc.detail)
		})
	}
}

func TestLineageAcceptancesOnTheirOwn(t *testing.T) {
	t.Parallel()

	entries, keys := demoLineage(t, 1)
	require.NoError(t, artifacts.CheckLineageAcceptances(entries))

	f1, f1Keys := format1Lineage(t, 1)
	require.NoError(t, artifacts.CheckLineageAcceptances(f1))

	f1WithAcceptance := slices.Clone(f1)
	f1WithAcceptance[0].Acceptances = []artifacts.SignedVaultDecision{
		signedDecision(t, f1[0].Manifest, demoOwnerID(), f1Keys[demoOwnerID()], artifacts.DecisionAccepted),
	}

	layout1Later := append(slices.Clone(entries), artifacts.LineageEntry{Manifest: demoVault(), Acceptances: nil})

	unknown := entries[1].Manifest
	unknown.Version = artifacts.VaultManifestVersion2 + 1
	unknownLayout := reaccept(t, entries, 1, entries[1].Manifest, keys)
	unknownLayout[1].Manifest = unknown

	for name, tc := range map[string]struct {
		entries []artifacts.LineageEntry
		index   int
	}{
		"a layout-1 root carrying an acceptance": {entries: f1WithAcceptance, index: 0},
		"a layout-1 version after the root":      {entries: layout1Later, index: 2},
		"an unknown layout":                      {entries: unknownLayout, index: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			requirePart(t, artifacts.CheckLineageAcceptances(tc.entries), artifacts.LineagePartAcceptances, tc.index)
		})
	}
}

func TestDecodeLineageEntryCapsTheDecisions(t *testing.T) {
	t.Parallel()

	entries, _ := demoLineage(t, 0)
	manifest := entries[0].Manifest

	// More decisions than any vault has participants, each well formed and
	// ascending by signer id, so only the cap refuses them.
	elements := make([][]byte, 0, accessrule.MaxParticipants+1)

	for i := range accessrule.MaxParticipants + 1 {
		holder, priv := newHolder(t, byte(0x30+i))
		elements = append(elements, encodeDecision(signedDecision(t, manifest, holder.SignerID, priv,
			artifacts.DecisionAccepted)))
	}

	_, err := artifacts.DecodeLineageEntry(encodeEntry(manifest, elements[:accessrule.MaxParticipants]...))
	require.NoError(t, err, "the limit itself decodes")

	_, err = artifacts.DecodeLineageEntry(encodeEntry(manifest, elements...))
	require.ErrorIs(t, err, artifacts.ErrInvalid)
}
