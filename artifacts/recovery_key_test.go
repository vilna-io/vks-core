package artifacts_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// demoRecoveryPublicKeyBytes is the length of every demo recovery public
// key. The key is opaque to this package; the length only has to be within
// the bound.
const demoRecoveryPublicKeyBytes = 65

// demoRecoveryPublicKey is the opaque recovery public key signer announces
// as issue: the last byte of the signer id followed by the issue number
// repeated, so every signer and every issue has distinct key bytes.
func demoRecoveryPublicKey(signer uuid.UUID, issue uint64) []byte {
	return append([]byte{signer[15]}, bytes.Repeat([]byte{byte(issue)}, demoRecoveryPublicKeyBytes-1)...)
}

// issuesUpTo returns the issues 1..n in ascending order.
func issuesUpTo(n uint64) []uint64 {
	issues := make([]uint64, 0, n)
	for issue := uint64(1); issue <= n; issue++ {
		issues = append(issues, issue)
	}

	return issues
}

// demoRecoveryKey is signer's announcement, in the demo vault, of its
// recovery key number issue while it holds the keys held, signed with that
// signer's demo identity key.
func demoRecoveryKey(t *testing.T, signer uuid.UUID, issue uint64, held []uint64) *artifacts.RecoveryKey {
	t.Helper()

	key, err := artifacts.NewRecoveryKey(demoSignerPrivateKeys(t)[signer], artifacts.RecoveryKey{
		Version:           0,
		VaultID:           demoVaultID(),
		SignerID:          signer,
		Issue:             issue,
		PublicKey:         demoRecoveryPublicKey(signer, issue),
		HeldIssues:        held,
		CreatedAtUnixMs:   demoCreatedAtUnixMs,
		IdentitySignature: nil,
	})
	require.NoError(t, err)

	return key
}

// resignRecoveryKey signs key's canonical bytes under the recovery key domain
// with the identity key of seed, without validating anything, so a test can
// produce a correctly signed key of a value the constructor refuses.
func resignRecoveryKey(t *testing.T, key *artifacts.RecoveryKey, seed byte) {
	t.Helper()

	_, priv := keypairFromSeed(t, seed)

	sig, err := identity.Sign(priv, canonical.DomainRecoveryKey, key.Canonical())
	require.NoError(t, err)

	key.IdentitySignature = sig
}

// attributed pairs key with the demo identity public key of its signer.
func attributed(t *testing.T, key *artifacts.RecoveryKey) artifacts.AttributedRecoveryKey {
	t.Helper()

	priv, ok := demoSignerPrivateKeys(t)[key.SignerID]
	require.True(t, ok, "no demo key for signer %s", key.SignerID)

	return artifacts.AttributedRecoveryKey{Key: key, IdentityPublicKey: publicOf(t, priv)}
}

// demoAttributedKeys returns the issue-1 recovery key of every participant
// of version, in participant order, each with its holder's identity key.
// Every participant must be a demo signer.
func demoAttributedKeys(t *testing.T, version artifacts.VaultManifest) []artifacts.AttributedRecoveryKey {
	t.Helper()

	keys := make([]artifacts.AttributedRecoveryKey, 0, len(version.Participants))
	for _, participant := range version.Participants {
		keys = append(keys, attributed(t, demoRecoveryKey(t, participant.SignerID, 1, []uint64{1})))
	}

	return keys
}

// demoKeySet is the recovery key set of demoVaultV2 over the issue-1 keys
// of its three holders. The vector file recovery_key.json records it.
func demoKeySet(t *testing.T) *artifacts.RecoveryKeySet {
	t.Helper()

	set, err := artifacts.NewRecoveryKeySet(demoVaultV2(), demoAttributedKeys(t, demoVaultV2()))
	require.NoError(t, err)

	return set
}

// demoKeySetHash is the hash of demoKeySet.
func demoKeySetHash(t *testing.T) string {
	t.Helper()

	return demoKeySet(t).Hash()
}

// reversedSeatsVault is demoVaultV2 with the seats handed out in reverse
// signer order: the owner on seat 3 and the manager on seat 1, so ascending
// seats and ascending signer ids give different orders.
func reversedSeatsVault(t *testing.T) artifacts.VaultManifest {
	t.Helper()

	vault := demoVaultV2()
	for i := range vault.Participants {
		vault.Participants[i].Seat = demoSeat(byte(len(vault.Participants) - i))
	}

	require.NoError(t, vault.Validate())

	return vault
}

// malformedOwnerKeyVault is demoVaultV2 in which the owner's recorded
// identity fingerprint is that of key.
func malformedOwnerKeyVault(t *testing.T, key identity.PublicKey) artifacts.VaultManifest {
	t.Helper()

	vault := demoVaultV2()
	require.Equal(t, demoOwnerID(), vault.Participants[0].SignerID)
	vault.Participants[0].IdentityKeyFingerprint = key.Fingerprint()
	require.NoError(t, vault.Validate())

	return vault
}

func TestRecoveryKeyVerifies(t *testing.T) {
	t.Parallel()

	ownerPub, _ := keypairFromSeed(t, demoOwnerSeed)

	k := demoRecoveryKey(t, demoOwnerID(), 1, []uint64{1})
	require.Equal(t, artifacts.RecoveryKeyVersion, k.Version)
	require.NoError(t, k.Verify(ownerPub))

	later := demoRecoveryKey(t, demoOwnerID(), 5, []uint64{2, 5})
	require.NoError(t, later.Verify(ownerPub), "held issues need not be consecutive")

	_, ownerPriv := keypairFromSeed(t, demoOwnerSeed)

	for name, mutate := range map[string]func(*artifacts.RecoveryKey){
		"64 held":       func(k *artifacts.RecoveryKey) { k.HeldIssues = issuesUpTo(64); k.Issue = 64 },
		"one-byte key":  func(k *artifacts.RecoveryKey) { k.PublicKey = []byte{0x01} },
		"1024-byte key": func(k *artifacts.RecoveryKey) { k.PublicKey = bytes.Repeat([]byte{0x01}, 1024) },
	} {
		key := *demoRecoveryKey(t, demoOwnerID(), 1, []uint64{1})
		mutate(&key)

		got, err := artifacts.NewRecoveryKey(ownerPriv, key)
		require.NoError(t, err, name)
		require.NoError(t, got.Verify(ownerPub), name)
	}
}

func TestRecoveryKeyRejects(t *testing.T) {
	t.Parallel()

	ownerPub, ownerPriv := keypairFromSeed(t, demoOwnerSeed)

	// NewRecoveryKey refuses each value with ErrInvalid; the same value,
	// signed anyway, fails Verify with ErrInvalid.
	for name, mutate := range map[string]func(*artifacts.RecoveryKey){
		"issue 0":          func(k *artifacts.RecoveryKey) { k.Issue, k.HeldIssues = 0, []uint64{0} },
		"held issue 0":     func(k *artifacts.RecoveryKey) { k.Issue, k.HeldIssues = 1, []uint64{0, 1} },
		"no held issues":   func(k *artifacts.RecoveryKey) { k.HeldIssues = nil },
		"held unsorted":    func(k *artifacts.RecoveryKey) { k.Issue, k.HeldIssues = 3, []uint64{2, 1, 3} },
		"held duplicate":   func(k *artifacts.RecoveryKey) { k.Issue, k.HeldIssues = 2, []uint64{2, 2} },
		"issue not held":   func(k *artifacts.RecoveryKey) { k.Issue, k.HeldIssues = 3, []uint64{1, 2} },
		"issue not newest": func(k *artifacts.RecoveryKey) { k.Issue, k.HeldIssues = 2, []uint64{2, 3} },
		"65 held":          func(k *artifacts.RecoveryKey) { k.HeldIssues = issuesUpTo(65); k.Issue = 65 },
		"empty key":        func(k *artifacts.RecoveryKey) { k.PublicKey = nil },
		"oversized key":    func(k *artifacts.RecoveryKey) { k.PublicKey = make([]byte, 1025) },
		"nil vault":        func(k *artifacts.RecoveryKey) { k.VaultID = uuid.Nil },
		"nil signer":       func(k *artifacts.RecoveryKey) { k.SignerID = uuid.Nil },
	} {
		key := *demoRecoveryKey(t, demoOwnerID(), 1, []uint64{1})
		mutate(&key)

		got, err := artifacts.NewRecoveryKey(ownerPriv, key)
		require.ErrorIs(t, err, artifacts.ErrInvalid, name)
		require.Nil(t, got, name)

		resignRecoveryKey(t, &key, demoOwnerSeed)
		require.ErrorIs(t, key.Verify(ownerPub), artifacts.ErrInvalid, name)
	}
}

func TestRecoveryKeyVerifyRefusesAnotherLayoutAndNil(t *testing.T) {
	t.Parallel()

	ownerPub, _ := keypairFromSeed(t, demoOwnerSeed)

	k := demoRecoveryKey(t, demoOwnerID(), 1, []uint64{1})
	k.Version = 2
	resignRecoveryKey(t, k, demoOwnerSeed)
	require.ErrorIs(t, k.Verify(ownerPub), artifacts.ErrUnsupported)

	var none *artifacts.RecoveryKey
	require.ErrorIs(t, none.Verify(ownerPub), artifacts.ErrInvalid)
}

func TestRecoveryKeySignatureCoversEveryField(t *testing.T) {
	t.Parallel()

	ownerPub, _ := keypairFromSeed(t, demoOwnerSeed)
	limitsPub, _ := keypairFromSeed(t, demoLimitsSeed)

	// Every encoded field except the layout gets another valid value, so
	// the signature is the only thing that can refuse it. The layout is
	// refused before the signature is read; that it is signed at all is
	// shown by the canonical bytes changing.
	flips := map[string]func(*artifacts.RecoveryKey){
		"vault_id":           func(k *artifacts.RecoveryKey) { k.VaultID = testUUID(t, 0x71) },
		"signer_id":          func(k *artifacts.RecoveryKey) { k.SignerID = demoLimitsID() },
		"issue":              func(k *artifacts.RecoveryKey) { k.Issue, k.HeldIssues = 3, []uint64{1, 3} },
		"public_key":         func(k *artifacts.RecoveryKey) { k.PublicKey = demoRecoveryPublicKey(demoOwnerID(), 9) },
		"held_issues":        func(k *artifacts.RecoveryKey) { k.HeldIssues = []uint64{2} },
		"created_at_unix_ms": func(k *artifacts.RecoveryKey) { k.CreatedAtUnixMs++ },
	}

	signed := demoRecoveryKey(t, demoOwnerID(), 2, []uint64{1, 2})
	require.NoError(t, signed.Verify(ownerPub))

	for name, flip := range flips {
		k := *signed
		flip(&k)
		require.NotEqual(t, signed.Canonical(), k.Canonical(), name)
		require.ErrorIs(t, k.Verify(ownerPub), artifacts.ErrSignatureInvalid, name)
	}

	layout := *signed
	layout.Version = 2
	require.NotEqual(t, signed.Canonical(), layout.Canonical(), "version")
	require.ErrorIs(t, layout.Verify(ownerPub), artifacts.ErrUnsupported, "version")

	require.Len(t, flips, 6, "seven encoded fields: the six above and the layout")

	require.ErrorIs(t, signed.Verify(limitsPub), artifacts.ErrSignatureInvalid, "another key")
	require.ErrorIs(t, signed.Verify(nil), artifacts.ErrSignatureInvalid, "no key")
}

func TestRecoveryKeyDecodeRoundTrips(t *testing.T) {
	t.Parallel()

	ownerPub, _ := keypairFromSeed(t, demoOwnerSeed)

	for _, key := range []*artifacts.RecoveryKey{
		demoRecoveryKey(t, demoOwnerID(), 1, []uint64{1}),
		demoRecoveryKey(t, demoOwnerID(), 7, []uint64{3, 5, 7}),
	} {
		raw := key.Canonical()

		got, err := artifacts.DecodeRecoveryKey(raw)
		require.NoError(t, err)
		require.Nil(t, got.IdentitySignature, "the signature is not part of the canonical bytes")
		require.Equal(t, raw, got.Canonical())

		got.IdentitySignature = key.IdentitySignature
		require.Equal(t, key, got)
		require.NoError(t, got.Verify(ownerPub))

		// The decoded value owns its bytes.
		for i := range raw {
			raw[i] = 0
		}

		require.Equal(t, key.Canonical(), got.Canonical())
	}

	valid := demoRecoveryKey(t, demoOwnerID(), 1, []uint64{1}).Canonical()

	_, err := artifacts.DecodeRecoveryKey(append(bytes.Clone(valid), 0x00))
	require.ErrorIs(t, err, artifacts.ErrInvalid, "trailing bytes")

	_, err = artifacts.DecodeRecoveryKey(valid[:len(valid)-1])
	require.ErrorIs(t, err, artifacts.ErrInvalid, "truncated")

	layout2 := *demoRecoveryKey(t, demoOwnerID(), 1, []uint64{1})
	layout2.Version = 2

	_, err = artifacts.DecodeRecoveryKey(layout2.Canonical())
	require.ErrorIs(t, err, artifacts.ErrUnsupported, "layout 2")

	tooMany := *demoRecoveryKey(t, demoOwnerID(), 1, []uint64{1})
	tooMany.HeldIssues, tooMany.Issue = issuesUpTo(65), 65

	_, err = artifacts.DecodeRecoveryKey(tooMany.Canonical())
	require.ErrorIs(t, err, artifacts.ErrInvalid, "more held issues than the limit")

	_, err = artifacts.DecodeRecoveryKey(recoveryKeyWithHeldElement([]byte{0x00, 0x00, 0x00, 0x01}))
	require.ErrorIs(t, err, artifacts.ErrInvalid, "a held issue that is not eight bytes")
}

// recoveryKeyWithHeldElement is the canonical encoding of the demo owner's
// issue-1 key with one held-issue element of raw bytes element.
func recoveryKeyWithHeldElement(element []byte) []byte {
	vault, signer := demoVaultID(), demoOwnerID()

	return canonical.New().
		Uint64(artifacts.RecoveryKeyVersion).
		Bytes(vault[:]).
		Bytes(signer[:]).
		Uint64(1).
		Bytes(demoRecoveryPublicKey(signer, 1)).
		Repeated(1, func(_ int, sub *canonical.Encoder) { sub.Bytes(element) }).
		Int64(demoCreatedAtUnixMs).
		Finish()
}

func TestRecoveryKeySetHashIgnoresInputOrder(t *testing.T) {
	t.Parallel()

	for _, version := range []artifacts.VaultManifest{demoVaultV2(), reversedSeatsVault(t)} {
		keys := demoAttributedKeys(t, version)

		first, err := artifacts.NewRecoveryKeySet(version, keys)
		require.NoError(t, err)
		require.Equal(t, version.VaultID, first.VaultID)
		require.Equal(t, version.Hash(), first.VaultHash)
		require.Len(t, first.Entries, len(version.Participants))
		require.True(t, slices.IsSortedFunc(first.Entries, func(a, b artifacts.RecoveryKeySetEntry) int {
			return strings.Compare(a.Seat, b.Seat)
		}), "entries are ascending by seat bytes")

		for _, entry := range first.Entries {
			seat, ok := version.SeatOf(entry.SignerID)
			require.True(t, ok)
			require.Equal(t, seat, entry.Seat)
			require.Equal(t, uint64(1), entry.Issue)
			require.Equal(t, demoRecoveryPublicKey(entry.SignerID, 1), entry.PublicKey)
		}

		for _, order := range [][]int{{0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
			permuted := make([]artifacts.AttributedRecoveryKey, 0, len(keys))
			for _, i := range order {
				permuted = append(permuted, keys[i])
			}

			got, err := artifacts.NewRecoveryKeySet(version, permuted)
			require.NoError(t, err)
			require.Equal(t, first, got, "order %v", order)
			require.Equal(t, first.Hash(), got.Hash(), "order %v", order)
		}
	}

	reversed, err := artifacts.NewRecoveryKeySet(reversedSeatsVault(t), demoAttributedKeys(t, reversedSeatsVault(t)))
	require.NoError(t, err)
	require.Equal(t, demoManagerID(), reversed.Entries[0].SignerID, "seat 1 is the manager's, so it comes first")
	require.Equal(t, demoOwnerID(), reversed.Entries[2].SignerID)
}

func TestRecoveryKeySetWorksForALayout1Vault(t *testing.T) {
	t.Parallel()

	version := demoVault()

	set, err := artifacts.NewRecoveryKeySet(version, demoAttributedKeys(t, version))
	require.NoError(t, err)
	require.Equal(t, version.Hash(), set.VaultHash)

	for _, entry := range set.Entries {
		require.Equal(t, artifacts.PartyName(entry.SignerID), entry.Seat, "a layout-1 seat is derived from the signer")
	}

	require.NotEqual(t, demoKeySetHash(t), set.Hash(), "the layout-2 version of the same signers is another set")
}

func TestRecoveryKeySetHashCoversEveryInput(t *testing.T) {
	t.Parallel()

	base := demoKeySet(t)
	baseHash := base.Hash()
	require.Equal(t, canonical.HashString(canonical.DomainRecoveryKeySet, base.Canonical()), baseHash)

	// Built through the constructor: the keys or the version differ.
	built := map[string]func() (artifacts.VaultManifest, []artifacts.AttributedRecoveryKey){
		"another issue": func() (artifacts.VaultManifest, []artifacts.AttributedRecoveryKey) {
			keys := demoAttributedKeys(t, demoVaultV2())
			keys[0] = attributed(t, demoRecoveryKey(t, demoOwnerID(), 2, []uint64{1, 2}))

			return demoVaultV2(), keys
		},
		"another public key": func() (artifacts.VaultManifest, []artifacts.AttributedRecoveryKey) {
			k := *demoRecoveryKey(t, demoOwnerID(), 1, []uint64{1})
			k.PublicKey = demoRecoveryPublicKey(demoOwnerID(), 9)
			signed, err := artifacts.NewRecoveryKey(demoSignerPrivateKeys(t)[demoOwnerID()], k)
			require.NoError(t, err)

			keys := demoAttributedKeys(t, demoVaultV2())
			keys[0] = attributed(t, signed)

			return demoVaultV2(), keys
		},
		"vault hash (another version)": func() (artifacts.VaultManifest, []artifacts.AttributedRecoveryKey) {
			version := demoVaultV2()
			version.ExpiresAtUnixMs++

			return version, demoAttributedKeys(t, version)
		},
		"seat (another assignment)": func() (artifacts.VaultManifest, []artifacts.AttributedRecoveryKey) {
			return reversedSeatsVault(t), demoAttributedKeys(t, reversedSeatsVault(t))
		},
	}

	for name, build := range built {
		version, keys := build()

		set, err := artifacts.NewRecoveryKeySet(version, keys)
		require.NoError(t, err, name)
		require.NotEqual(t, baseHash, set.Hash(), name)
	}

	// Field by field: every encoded value is covered.
	fields := map[string]func(*artifacts.RecoveryKeySet){
		"vault_id":   func(s *artifacts.RecoveryKeySet) { s.VaultID = testUUID(t, 0x71) },
		"vault_hash": func(s *artifacts.RecoveryKeySet) { s.VaultHash = demoVault().Hash() },
		"seat":       func(s *artifacts.RecoveryKeySet) { s.Entries[0].Seat = demoSeat(9) },
		"signer_id":  func(s *artifacts.RecoveryKeySet) { s.Entries[0].SignerID = testUUID(t, 0x72) },
		"issue":      func(s *artifacts.RecoveryKeySet) { s.Entries[0].Issue = 2 },
		"public_key": func(s *artifacts.RecoveryKeySet) { s.Entries[0].PublicKey = []byte{0x01} },
		"entries":    func(s *artifacts.RecoveryKeySet) { s.Entries = s.Entries[:2] },
	}

	for name, mutate := range fields {
		set := *demoKeySet(t)
		set.Entries = slices.Clone(set.Entries)
		mutate(&set)
		require.NotEqual(t, baseHash, set.Hash(), name)
	}
}

func TestNewRecoveryKeySetRejects(t *testing.T) {
	t.Parallel()

	limitsPriv := demoSignerPrivateKeys(t)[demoLimitsID()]
	stranger, strangerPriv := newHolder(t, 0x30)

	// resigned returns a correctly signed owner key edited by edit, signed
	// with priv and attributed to pub, without validating anything.
	resigned := func(
		edit func(*artifacts.RecoveryKey), priv identity.PrivateKey, pub identity.PublicKey,
	) artifacts.AttributedRecoveryKey {
		key := *demoRecoveryKey(t, demoOwnerID(), 1, []uint64{1})
		edit(&key)

		sig, err := identity.Sign(priv, canonical.DomainRecoveryKey, key.Canonical())
		require.NoError(t, err)

		key.IdentitySignature = sig

		return artifacts.AttributedRecoveryKey{Key: &key, IdentityPublicKey: pub}
	}
	ownerPriv := demoSignerPrivateKeys(t)[demoOwnerID()]
	keep := func(*artifacts.RecoveryKey) {}
	malformedOwnerKey := publicOf(t, ownerPriv)[:31]

	// withOwner replaces the owner's key (participant 0) of the honest set.
	withOwner := func(owner artifacts.AttributedRecoveryKey) []artifacts.AttributedRecoveryKey {
		keys := demoAttributedKeys(t, demoVaultV2())
		keys[0] = owner

		return keys
	}

	cases := map[string]struct {
		version artifacts.VaultManifest
		keys    []artifacts.AttributedRecoveryKey
		want    error
	}{
		"invalid version": {
			version: func() artifacts.VaultManifest {
				v := demoVaultV2()
				v.ExpiresAtUnixMs = v.CreatedAtUnixMs

				return v
			}(),
			keys: demoAttributedKeys(t, demoVaultV2()),
			want: artifacts.ErrInvalid,
		},
		"missing holder": {
			version: demoVaultV2(), keys: demoAttributedKeys(t, demoVaultV2())[:2], want: artifacts.ErrInvalid,
		},
		"extra non-participant": {
			version: demoVaultV2(),
			keys: append(demoAttributedKeys(t, demoVaultV2()), resigned(
				func(k *artifacts.RecoveryKey) { k.SignerID = stranger.SignerID },
				strangerPriv, publicOf(t, strangerPriv))),
			want: artifacts.ErrInvalid,
		},
		"two keys of one signer": {
			version: demoVaultV2(),
			keys: append(demoAttributedKeys(t, demoVaultV2()),
				attributed(t, demoRecoveryKey(t, demoOwnerID(), 2, []uint64{1, 2}))),
			want: artifacts.ErrInvalid,
		},
		"another vault": {
			version: demoVaultV2(),
			keys: withOwner(resigned(func(k *artifacts.RecoveryKey) { k.VaultID = testUUID(t, 0x70) },
				ownerPriv, publicOf(t, ownerPriv))),
			want: artifacts.ErrInvalid,
		},
		// A well-formed key that is not the one the version records makes
		// whatever it verifies not the holder's signature.
		"signed by another holder's identity key": {
			version: demoVaultV2(),
			keys:    withOwner(resigned(keep, limitsPriv, publicOf(t, limitsPriv))),
			want:    artifacts.ErrSignatureInvalid,
		},
		"identity key not the participant's fingerprint": {
			version: demoVaultV2(),
			keys:    withOwner(resigned(keep, ownerPriv, publicOf(t, limitsPriv))),
			want:    artifacts.ErrSignatureInvalid,
		},
		"no identity key": {
			version: demoVaultV2(), keys: withOwner(resigned(keep, ownerPriv, nil)), want: artifacts.ErrInvalid,
		},
		// The version records the fingerprint of a malformed key, so only
		// the key's own form can refuse it before its signature is read.
		"malformed identity key with the recorded fingerprint": {
			version: malformedOwnerKeyVault(t, malformedOwnerKey),
			keys:    withOwner(resigned(keep, ownerPriv, malformedOwnerKey)),
			want:    artifacts.ErrInvalid,
		},
		"nil key": {
			version: demoVaultV2(),
			keys: withOwner(artifacts.AttributedRecoveryKey{
				Key: nil, IdentityPublicKey: publicOf(t, ownerPriv),
			}),
			want: artifacts.ErrInvalid,
		},
		"bad signature": {
			version: demoVaultV2(),
			keys: withOwner(func() artifacts.AttributedRecoveryKey {
				owner := attributed(t, demoRecoveryKey(t, demoOwnerID(), 1, []uint64{1}))
				owner.Key.IdentitySignature[0] ^= 0xff

				return owner
			}()),
			want: artifacts.ErrSignatureInvalid,
		},
		"invalid key": {
			version: demoVaultV2(),
			keys: withOwner(resigned(func(k *artifacts.RecoveryKey) { k.HeldIssues = nil },
				ownerPriv, publicOf(t, ownerPriv))),
			want: artifacts.ErrInvalid,
		},
		"key of another layout": {
			version: demoVaultV2(),
			keys: withOwner(resigned(func(k *artifacts.RecoveryKey) { k.Version = 2 },
				ownerPriv, publicOf(t, ownerPriv))),
			want: artifacts.ErrUnsupported,
		},
		"two holders with equal public key": {
			version: demoVaultV2(),
			keys: func() []artifacts.AttributedRecoveryKey {
				keys := demoAttributedKeys(t, demoVaultV2())
				k := *demoRecoveryKey(t, demoLimitsID(), 1, []uint64{1})
				k.PublicKey = demoRecoveryPublicKey(demoOwnerID(), 1)
				signed, err := artifacts.NewRecoveryKey(limitsPriv, k)
				require.NoError(t, err)
				keys[1] = attributed(t, signed)

				return keys
			}(),
			want: artifacts.ErrInvalid,
		},
	}

	for name, tc := range cases {
		got, err := artifacts.NewRecoveryKeySet(tc.version, tc.keys)
		require.ErrorIs(t, err, tc.want, name)
		require.Nil(t, got, name)

		if !errors.Is(tc.want, artifacts.ErrSignatureInvalid) {
			require.NotErrorIs(t, err, artifacts.ErrSignatureInvalid,
				"%s: refused before any signature is relied on", name)
		}
	}
}

// recoveryKeyVectorFile mirrors testdata/vectors/recovery_key.json.
type recoveryKeyVectorFile struct {
	Warning        string                     `json:"warning"`
	Note           string                     `json:"note"`
	RecoveryKeys   []recoveryKeyVectorRecord  `json:"recovery_keys"`
	RecoveryKeySet recoveryKeySetVectorRecord `json:"recovery_key_set"`
}

type recoveryKeyVectorRecord struct {
	Domain            string   `json:"domain"`
	SeedHex           string   `json:"seed_hex"`
	IdentityPublicKey string   `json:"identity_public_key_hex"`
	Version           uint64   `json:"version"`
	VaultID           string   `json:"vault_id"`
	SignerID          string   `json:"signer_id"`
	Issue             uint64   `json:"issue"`
	PublicKeyHex      string   `json:"public_key_hex"`
	HeldIssues        []uint64 `json:"held_issues"`
	CreatedAtUnixMs   int64    `json:"created_at_unix_ms"`
	CanonicalHex      string   `json:"canonical_hex"`
	SignatureHex      string   `json:"identity_signature_hex"`
}

type recoveryKeySetVectorRecord struct {
	Domain       string                            `json:"domain"`
	VaultID      string                            `json:"vault_id"`
	VaultHash    string                            `json:"vault_hash"`
	Entries      []recoveryKeySetEntryVectorRecord `json:"entries"`
	CanonicalHex string                            `json:"canonical_hex"`
	Hash         string                            `json:"hash"`
}

type recoveryKeySetEntryVectorRecord struct {
	Seat         string `json:"seat"`
	SignerID     string `json:"signer_id"`
	Issue        uint64 `json:"issue"`
	PublicKeyHex string `json:"public_key_hex"`
}

func TestRecoveryKeyVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/recovery_key.json")
	require.NoError(t, err)

	var file recoveryKeyVectorFile

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(&file))
	require.Len(t, file.RecoveryKeys, 3, "one key per demo signer")

	keys := make([]artifacts.AttributedRecoveryKey, 0, len(file.RecoveryKeys))

	for _, rec := range file.RecoveryKeys {
		require.Equal(t, "VKS_RECOVERY_KEY_V1", rec.Domain)
		require.Equal(t, artifacts.RecoveryKeyVersion, rec.Version)

		pub, priv := keypairFromSeed(t, mustSeedByte(t, rec.SeedHex))
		require.Equal(t, rec.IdentityPublicKey, hex.EncodeToString(pub))

		got, err := artifacts.NewRecoveryKey(priv, artifacts.RecoveryKey{
			Version:           0,
			VaultID:           uuid.MustParse(rec.VaultID),
			SignerID:          uuid.MustParse(rec.SignerID),
			Issue:             rec.Issue,
			PublicKey:         mustDecodeHex(t, rec.PublicKeyHex),
			HeldIssues:        rec.HeldIssues,
			CreatedAtUnixMs:   rec.CreatedAtUnixMs,
			IdentitySignature: nil,
		})
		require.NoError(t, err)

		require.Equal(t, rec.CanonicalHex, hex.EncodeToString(got.Canonical()))
		require.Equal(t, rec.SignatureHex, hex.EncodeToString(got.IdentitySignature))
		require.NoError(t, got.Verify(pub))

		decoded, err := artifacts.DecodeRecoveryKey(mustDecodeHex(t, rec.CanonicalHex))
		require.NoError(t, err)

		decoded.IdentitySignature = got.IdentitySignature
		require.Equal(t, got, decoded, "the vector's canonical bytes decode to the key they encode")
		require.Equal(t, demoRecoveryKey(t, got.SignerID, 1, []uint64{1}), got,
			"the vector records the keys this package's fixtures build")

		keys = append(keys, artifacts.AttributedRecoveryKey{Key: got, IdentityPublicKey: pub})
	}

	set, err := artifacts.NewRecoveryKeySet(demoVaultV2(), keys)
	require.NoError(t, err)

	rec := file.RecoveryKeySet
	require.Equal(t, "VKS_RECOVERY_KEY_SET_V1", rec.Domain)
	require.Equal(t, rec.VaultID, set.VaultID.String())
	require.Equal(t, rec.VaultHash, set.VaultHash)
	require.Len(t, rec.Entries, len(set.Entries))

	for i, entry := range set.Entries {
		require.Equal(t, rec.Entries[i].Seat, entry.Seat)
		require.Equal(t, rec.Entries[i].SignerID, entry.SignerID.String())
		require.Equal(t, rec.Entries[i].Issue, entry.Issue)
		require.Equal(t, rec.Entries[i].PublicKeyHex, hex.EncodeToString(entry.PublicKey))
	}

	require.Equal(t, rec.CanonicalHex, hex.EncodeToString(set.Canonical()))
	require.Equal(t, rec.Hash, set.Hash())
	require.Equal(t, demoKeySetHash(t), rec.Hash, "the vector records demoKeySet")
}

// TestDecodeRecoveryKeyRefusesAnOverlongPublicKey: the decoder refuses a
// recovery public key longer than MaxRecoveryPublicKeyBytes before copying
// it, and still decodes one of exactly that length.
func TestDecodeRecoveryKeyRefusesAnOverlongPublicKey(t *testing.T) {
	t.Parallel()

	key := *demoRecoveryKey(t, demoOwnerID(), 1, []uint64{1})

	key.PublicKey = make([]byte, artifacts.MaxRecoveryPublicKeyBytes+1)
	got, err := artifacts.DecodeRecoveryKey(key.Canonical())
	require.ErrorIs(t, err, artifacts.ErrInvalid)
	require.ErrorContains(t, err, "at most")
	require.Nil(t, got)

	key.PublicKey = make([]byte, artifacts.MaxRecoveryPublicKeyBytes)
	_, err = artifacts.DecodeRecoveryKey(key.Canonical())
	require.NoError(t, err)
}
