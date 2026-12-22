package artifacts_test

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
)

// successorCheckNames is the list VerifySuccessor runs, in order.
func successorCheckNames() []string {
	return []string{
		"both certificates verify",
		"successor names its predecessor",
		"account, key and address are unchanged",
		"key epoch increases",
		"predecessor lineage is a proper prefix",
		"origins match holder changes",
		"own public shares are unchanged",
	}
}

// successorSpec is the spec of the certificate that continues prev's key
// over l: the same key and address, the key epoch one higher, every
// attestation naming prev as its base, carried where the seat's holder is
// prev's holder of it and restored otherwise. The own public share of each
// seat is shares[seat]; a nil shares map takes the shares prev's key
// attestations record per seat, and keeps the default ones when prev has
// none (layout 1).
func successorSpec(
	t *testing.T, prev *artifacts.AccountCertificate, lineage signedLineage, shares map[string][]byte,
) certV2Spec {
	t.Helper()

	perSeat := shares
	if perSeat == nil {
		perSeat = make(map[string][]byte, len(prev.KeyAttestations))
		for _, a := range prev.KeyAttestations {
			perSeat[a.Seat] = a.OwnPublicShare
		}
	}

	version := lineage.entries[len(lineage.entries)-1].Manifest

	spec := carriedSpec(lineage, prev.Hash())
	spec.keyEpoch = prev.KeyEpoch + 1
	spec.editAttestation = func(_ int, a *artifacts.KeyAttestation) {
		a.Origin = artifacts.KeyOriginRestored

		holder, _ := version.HolderOf(a.Seat)
		if held, ok := prev.VaultManifest.HolderOf(a.Seat); ok && sameParticipant(held, holder) {
			a.Origin = artifacts.KeyOriginCarried
		}

		if share, ok := perSeat[a.Seat]; ok {
			a.OwnPublicShare = share
		}
	}

	return spec
}

// sameParticipant compares two participants as holders: signer id and both
// key fingerprints, not the seat a layout-1 participant does not store.
func sameParticipant(a, b artifacts.Participant) bool {
	return a.SignerID == b.SignerID &&
		a.IdentityKeyFingerprint == b.IdentityKeyFingerprint &&
		a.EncryptionKeyFingerprint == b.EncryptionKeyFingerprint
}

// demoSuccessorCertificate is the complete, signed certificate that
// continues prev's key over lineage (see successorSpec): activation tests
// over the new version's quorums and acceptances by its holders.
func demoSuccessorCertificate(
	t *testing.T,
	prev *artifacts.AccountCertificate,
	lineage []artifacts.LineageEntry,
	keys map[uuid.UUID]identity.PrivateKey,
	shares map[string][]byte,
) *artifacts.AccountCertificate {
	t.Helper()

	return certificateFromSpec(t, successorSpec(t, prev, lineageOf(lineage, keys), shares))
}

// requireOnlySuccessorCheckFails asserts that name is the one check of
// VerifySuccessor that fails, with a detail.
func requireOnlySuccessorCheckFails(t *testing.T, result artifacts.VerifyResult, name string) {
	t.Helper()

	require.False(t, result.OK())
	require.Equal(t, successorCheckNames(), checkNames(result))

	for _, check := range result.Checks {
		if check.Name == name {
			require.False(t, check.Passed, "check %q passed", name)
			require.NotEmpty(t, check.Detail, "check %q failed without saying why", name)

			continue
		}

		require.True(t, check.Passed, "check %q failed as well: %s", check.Name, check.Detail)
	}
}

// requireSuccessorOK asserts that every check of result passed.
func requireSuccessorOK(t *testing.T, result artifacts.VerifyResult) {
	t.Helper()

	failure, failed := result.FirstFailure()
	require.False(t, failed, "check %q failed: %s", failure.Name, failure.Detail)
	require.Equal(t, successorCheckNames(), checkNames(result))
}

// successorPair is a predecessor certificate and its successor.
type successorPair struct {
	prev, next *artifacts.AccountCertificate
}

// depthOneSuccessor is demoCertificateV2 and the certificate that carries
// its key to depth 1 of the demo lineage, where seat demoSeat(2) is restored.
func depthOneSuccessor(t *testing.T) successorPair {
	t.Helper()

	prev := demoCertificateV2(t)
	entries, keys := demoLineage(t, 1)

	return successorPair{prev: prev, next: demoSuccessorCertificate(t, prev, entries, keys, nil)}
}

func TestVerifySuccessorAcceptsALayout1Predecessor(t *testing.T) {
	t.Parallel()

	prev := demoCertificate(t)
	entries, keys := layout1Lineage(t, 1)
	next := demoSuccessorCertificate(t, prev, entries[:2], keys, nil)

	requireSuccessorOK(t, artifacts.VerifySuccessor(prev, next, verifySet()))
}

func TestVerifySuccessorAcceptsAChainOfTwo(t *testing.T) {
	t.Parallel()

	first := demoCertificateV2(t)
	entries, keys := demoLineage(t, 2)

	second := demoSuccessorCertificate(t, first, entries[:2], keys, nil)
	requireSuccessorOK(t, artifacts.VerifySuccessor(first, second, verifySet()))

	third := demoSuccessorCertificate(t, second, entries, keys, nil)
	requireSuccessorOK(t, artifacts.VerifySuccessor(second, third, verifySet()))

	origins := map[string]artifacts.KeyOrigin{}
	for _, a := range third.KeyAttestations {
		origins[a.Seat] = a.Origin
	}

	require.Equal(t, map[string]artifacts.KeyOrigin{
		demoSeat(1): artifacts.KeyOriginCarried,
		demoSeat(2): artifacts.KeyOriginCarried,
		demoSeat(3): artifacts.KeyOriginRestored,
	}, origins, "the second step restores only the seat it replaces")
}

// TestVerifySuccessorAcceptsASuccessorTwoVersionsDeeper: the account's key
// is carried straight from the vault's first version to its third; two
// seats changed holder in between and both are restored.
func TestVerifySuccessorAcceptsASuccessorTwoVersionsDeeper(t *testing.T) {
	t.Parallel()

	prev := demoCertificateV2(t)
	entries, keys := demoLineage(t, 2)
	next := demoSuccessorCertificate(t, prev, entries, keys, nil)

	require.Len(t, prev.Lineage, 1)
	require.Len(t, next.Lineage, 3)
	requireSuccessorOK(t, artifacts.VerifySuccessor(prev, next, verifySet()))

	origins := map[string]artifacts.KeyOrigin{}
	for _, a := range next.KeyAttestations {
		origins[a.Seat] = a.Origin
	}

	require.Equal(t, map[string]artifacts.KeyOrigin{
		demoSeat(1): artifacts.KeyOriginCarried,
		demoSeat(2): artifacts.KeyOriginRestored,
		demoSeat(3): artifacts.KeyOriginRestored,
	}, origins)
}

// TestVerifySuccessorAcceptsAHolderChangedTwice: between the two
// certificates seat demoSeat(2) changed holder twice. Only the holder of the
// successor's version attests the seat, and its share is restored.
func TestVerifySuccessorAcceptsAHolderChangedTwice(t *testing.T) {
	t.Parallel()

	const seedBase = 0x50

	prev := demoCertificateV2(t)
	entries, keys := buildLineage(t, demoVaultV2(), 2, demoSeat(2), demoSeat(2), seedBase)
	next := demoSuccessorCertificate(t, prev, entries, keys, nil)

	requireSuccessorOK(t, artifacts.VerifySuccessor(prev, next, verifySet()))

	original, ok := prev.VaultManifest.HolderOf(demoSeat(2))
	require.True(t, ok)
	between, ok := entries[1].Manifest.HolderOf(demoSeat(2))
	require.True(t, ok)
	final, ok := next.VaultManifest.HolderOf(demoSeat(2))
	require.True(t, ok)
	require.NotEqual(t, original.SignerID, between.SignerID)
	require.NotEqual(t, between.SignerID, final.SignerID)

	for _, a := range next.KeyAttestations {
		if a.Seat != demoSeat(2) {
			require.Equal(t, artifacts.KeyOriginCarried, a.Origin, "seat %q", a.Seat)

			continue
		}

		require.Equal(t, final.SignerID, a.SignerID)
		require.Equal(t, artifacts.KeyOriginRestored, a.Origin)
	}
}

// TestVerifySuccessorRefusesASiblingLineage: the predecessor's vault went
// V0 → V1a, the successor's V0 → V1b → V2, where V1b replaced another seat
// than V1a did. Each certificate is valid on its own, the successor names
// the predecessor and keeps its key; only the lineage comparison shows that
// the successor's history does not contain the predecessor's version.
func TestVerifySuccessorRefusesASiblingLineage(t *testing.T) {
	t.Parallel()

	prevEntries, keys := demoLineage(t, 1) // V0, V1a: seat 2 replaced
	prev := certificateOverLineage(t, lineageOf(prevEntries, keys))

	sibling, siblingPriv := newHolder(t, 0x51)
	keys[sibling.SignerID] = siblingPriv

	v1b := replaceWith(t, prevEntries[0].Manifest, demoSeat(3), sibling)
	require.NotEqual(t, prevEntries[1].Manifest.Hash(), v1b.Hash())

	later, laterPriv := newHolder(t, 0x52)
	keys[later.SignerID] = laterPriv

	v2 := replaceWith(t, v1b, demoSeat(2), later)

	nextEntries := []artifacts.LineageEntry{
		prevEntries[0],
		{Manifest: v1b, Acceptances: acceptAll(t, v1b, keys)},
		{Manifest: v2, Acceptances: acceptAll(t, v2, keys)},
	}
	next := demoSuccessorCertificate(t, prev, nextEntries, keys, nil)

	result := artifacts.VerifySuccessor(prev, next, verifySet())
	require.False(t, result.OK())
	require.False(t, checkNamed(t, result, "predecessor lineage is a proper prefix").Passed)
	require.True(t, checkNamed(t, result, "both certificates verify").Passed, "both files are valid on their own")
	requireOnlySuccessorCheckFails(t, result, "predecessor lineage is a proper prefix")
}

func TestVerifySuccessorRefusesTheSameVersion(t *testing.T) {
	t.Parallel()

	entries, keys := demoLineage(t, 1)
	prev := certificateOverLineage(t, lineageOf(entries, keys))
	next := demoSuccessorCertificate(t, prev, entries, keys, nil)

	requireOnlySuccessorCheckFails(t, artifacts.VerifySuccessor(prev, next, verifySet()),
		"predecessor lineage is a proper prefix")
}

func TestVerifySuccessorRefusesAShorterLineage(t *testing.T) {
	t.Parallel()

	entries, keys := demoLineage(t, 1)
	prev := certificateOverLineage(t, lineageOf(entries, keys))
	next := demoSuccessorCertificate(t, prev, entries[:1], keys, nil)

	requireOnlySuccessorCheckFails(t, artifacts.VerifySuccessor(prev, next, verifySet()),
		"predecessor lineage is a proper prefix")
}

func TestVerifySuccessorRefusesAnotherPredecessor(t *testing.T) {
	t.Parallel()

	prev := demoCertificateV2(t)
	entries, keys := demoLineage(t, 1)

	spec := successorSpec(t, prev, lineageOf(entries, keys), nil)
	spec.previous = demoCertificate(t).Hash()
	next := certificateFromSpec(t, spec)

	requireOnlySuccessorCheckFails(t, artifacts.VerifySuccessor(prev, next, verifySet()),
		"successor names its predecessor")
}

func TestVerifySuccessorRefusesAnotherAccount(t *testing.T) {
	t.Parallel()

	prev := demoCertificateV2(t)
	entries, keys := demoLineage(t, 1)

	spec := successorSpec(t, prev, lineageOf(entries, keys), nil)
	spec.editHeader = func(c *artifacts.AccountCertificate) {
		c.AccountID = testUUID(t, 0x0e)
		c.AccountManifest.AccountID = c.AccountID
		c.AccountManifestHash = c.AccountManifest.Hash()
	}
	next := certificateFromSpec(t, spec)

	requireOnlySuccessorCheckFails(t, artifacts.VerifySuccessor(prev, next, verifySet()),
		"account, key and address are unchanged")
}

// rekeyed is the scalar of the other account key the key tests use.
const rekeyed = 7

func TestVerifySuccessorRefusesAnotherKey(t *testing.T) {
	t.Parallel()

	prev := demoCertificateV2(t)
	entries, keys := demoLineage(t, 1)

	otherPriv := secp256k1.PrivKeyFromBytes(scalarBytes(rekeyed))
	otherPub := otherPriv.PubKey().SerializeUncompressed()
	otherAddress, err := evmChecksumAddress(otherPub)
	require.NoError(t, err)

	spec := successorSpec(t, prev, lineageOf(entries, keys), nil)
	spec.editHeader = func(c *artifacts.AccountCertificate) {
		c.PublicKey = append([]byte(nil), otherPub...)
		c.Address = otherAddress
	}
	carried := spec.editAttestation
	spec.editAttestation = func(i int, a *artifacts.KeyAttestation) {
		carried(i, a)
		a.PublicKey = append([]byte(nil), otherPub...)
		a.Address = otherAddress
	}

	next := certificateFromSpec(t, spec)
	resignActivationTests(t, next, otherPriv)
	reacceptCertificate(t, next, keys)

	requireOnlySuccessorCheckFails(t, artifacts.VerifySuccessor(prev, next, verifySet()),
		"account, key and address are unchanged")
}

// resignActivationTests replaces the signature of every activation test of
// cert with priv's signature over the same challenge digest.
func resignActivationTests(t *testing.T, cert *artifacts.AccountCertificate, priv *secp256k1.PrivateKey) {
	t.Helper()

	for _, test := range cert.ActivationTests {
		digest, err := hex.DecodeString(strings.TrimPrefix(test.ChallengeHash, "sha256:"))
		require.NoError(t, err)

		test.Signature = toDER(t, dcrecdsa.Sign(priv, digest))
	}
}

// formatStub is a family with any id whose derivation answers one address.
type formatStub struct {
	derivingStub

	id protocol.Family
}

func (s formatStub) ID() protocol.Family { return s.id }

func (formatStub) Networks(protocol.AddressFormat) (chain.NetworkSet, bool) {
	return chain.NetworkSet{}, false
}

func TestVerifySuccessorRefusesAnotherAddressFormat(t *testing.T) {
	t.Parallel()

	prev := demoCertificateV2(t)
	entries, keys := demoLineage(t, 1)

	spec := successorSpec(t, prev, lineageOf(entries, keys), nil)
	spec.editHeader = func(c *artifacts.AccountCertificate) {
		c.AccountManifest.AddressFormat = protocol.AddressFormatTron
		c.AccountManifestHash = c.AccountManifest.Hash()
	}
	next := certificateFromSpec(t, spec)

	set := setOf(
		setEntry{protocol.FamilyEVM, evmAddressStub{}},
		setEntry{protocol.FamilyTron, formatStub{address: next.Address, id: protocol.FamilyTron}},
	)

	requireOnlySuccessorCheckFails(t, artifacts.VerifySuccessor(prev, next, set),
		"account, key and address are unchanged")
}

func TestVerifySuccessorRefusesAnotherProtocolBlock(t *testing.T) {
	t.Parallel()

	prev := demoCertificateV2(t)
	entries, keys := demoLineage(t, 1)

	spec := successorSpec(t, prev, lineageOf(entries, keys), nil)
	spec.editHeader = func(c *artifacts.AccountCertificate) {
		c.AccountManifest.Protocol.BackendVersion += "+other"
		c.AccountManifestHash = c.AccountManifest.Hash()
	}
	next := certificateFromSpec(t, spec)

	requireOnlySuccessorCheckFails(t, artifacts.VerifySuccessor(prev, next, verifySet()),
		"account, key and address are unchanged")
}

func TestVerifySuccessorRefusesAnEqualKeyEpoch(t *testing.T) {
	t.Parallel()

	first := demoCertificateV2(t)
	entries, keys := demoLineage(t, 2)
	prev := demoSuccessorCertificate(t, first, entries[:2], keys, nil)
	require.Equal(t, uint64(1), prev.KeyEpoch)

	spec := successorSpec(t, prev, lineageOf(entries, keys), nil)
	spec.keyEpoch = prev.KeyEpoch
	next := certificateFromSpec(t, spec)

	requireOnlySuccessorCheckFails(t, artifacts.VerifySuccessor(prev, next, verifySet()),
		"key epoch increases")
}

// originEdited is the depth-1 successor of demoCertificateV2 with the
// origin of seat set to origin.
func originEdited(t *testing.T, seat string, origin artifacts.KeyOrigin) artifacts.VerifyResult {
	t.Helper()

	prev := demoCertificateV2(t)
	entries, keys := demoLineage(t, 1)

	spec := successorSpec(t, prev, lineageOf(entries, keys), nil)
	honest := spec.editAttestation
	spec.editAttestation = func(i int, a *artifacts.KeyAttestation) {
		honest(i, a)

		if a.Seat == seat {
			a.Origin = origin
		}
	}

	return artifacts.VerifySuccessor(prev, certificateFromSpec(t, spec), verifySet())
}

func TestVerifySuccessorRefusesACarriedNewHolder(t *testing.T) {
	t.Parallel()

	requireOnlySuccessorCheckFails(t, originEdited(t, demoSeat(2), artifacts.KeyOriginCarried),
		"origins match holder changes")
}

func TestVerifySuccessorRefusesARestoredKeptHolder(t *testing.T) {
	t.Parallel()

	requireOnlySuccessorCheckFails(t, originEdited(t, demoSeat(1), artifacts.KeyOriginRestored),
		"origins match holder changes")
}

func TestVerifySuccessorRefusesAChangedOwnShare(t *testing.T) {
	t.Parallel()

	prev := demoCertificateV2(t)
	entries, keys := demoLineage(t, 1)

	shares := map[string][]byte{}
	for _, a := range prev.KeyAttestations {
		shares[a.Seat] = a.OwnPublicShare
	}

	shares[demoSeat(2)] = ownShare(t, 50)
	next := demoSuccessorCertificate(t, prev, entries, keys, shares)

	requireOnlySuccessorCheckFails(t, artifacts.VerifySuccessor(prev, next, verifySet()),
		"own public shares are unchanged")
}

func TestVerifySuccessorRefusesACertificateThatDoesNotVerify(t *testing.T) {
	t.Parallel()

	cases := map[string]func(prev, next *artifacts.AccountCertificate){
		"predecessor without an acceptance": func(prev, _ *artifacts.AccountCertificate) {
			prev.Acceptances = prev.Acceptances[1:]
		},
		"successor without an acceptance": func(_, next *artifacts.AccountCertificate) {
			next.Acceptances = next.Acceptances[1:]
		},
	}

	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			pair := depthOneSuccessor(t)
			prev, next := pair.prev, pair.next
			edit(prev, next)

			requireOnlySuccessorCheckFails(t, artifacts.VerifySuccessor(prev, next, verifySet()),
				"both certificates verify")
		})
	}
}

// TestVerifySuccessorReadsOwnSharesPerSeat: the successor's attestations are
// in signer-id order, which a replacement reorders, so comparing shares by
// position would fail an honest successor; the depth-1 version moves the
// restored holder of seat 2 to another position.
func TestVerifySuccessorReadsOwnSharesPerSeat(t *testing.T) {
	t.Parallel()

	pair := depthOneSuccessor(t)
	prev, next := pair.prev, pair.next

	moved := false

	for i, a := range next.KeyAttestations {
		if a.Seat != prev.KeyAttestations[i].Seat {
			moved = true
		}
	}

	require.True(t, moved, "the fixture must reorder seats")
	requireSuccessorOK(t, artifacts.VerifySuccessor(prev, next, verifySet()))
}

func TestVerifySuccessorNeverPanics(t *testing.T) {
	t.Parallel()

	cases := map[string]func(t *testing.T) (*artifacts.AccountCertificate, *artifacts.AccountCertificate){
		"nil predecessor": func(t *testing.T) (*artifacts.AccountCertificate, *artifacts.AccountCertificate) {
			t.Helper()

			next := depthOneSuccessor(t).next

			return nil, next
		},
		"nil successor": func(t *testing.T) (*artifacts.AccountCertificate, *artifacts.AccountCertificate) {
			t.Helper()

			return demoCertificateV2(t), nil
		},
		"both nil": func(*testing.T) (*artifacts.AccountCertificate, *artifacts.AccountCertificate) {
			return nil, nil
		},
		"zero values": func(*testing.T) (*artifacts.AccountCertificate, *artifacts.AccountCertificate) {
			return &artifacts.AccountCertificate{}, &artifacts.AccountCertificate{}
		},
		"zero layout-2 values": func(*testing.T) (*artifacts.AccountCertificate, *artifacts.AccountCertificate) {
			return &artifacts.AccountCertificate{Version: artifacts.AccountCertificateVersion2},
				&artifacts.AccountCertificate{Version: artifacts.AccountCertificateVersion2}
		},
		"nil key attestations": func(t *testing.T) (*artifacts.AccountCertificate, *artifacts.AccountCertificate) {
			t.Helper()

			pair := depthOneSuccessor(t)
			prev, next := pair.prev, pair.next
			prev.KeyAttestations[0] = nil
			next.KeyAttestations[1] = nil

			return prev, next
		},
		"no key attestations": func(t *testing.T) (*artifacts.AccountCertificate, *artifacts.AccountCertificate) {
			t.Helper()

			pair := depthOneSuccessor(t)
			prev, next := pair.prev, pair.next
			prev.KeyAttestations = nil
			next.KeyAttestations = next.KeyAttestations[:1]

			return prev, next
		},
		"nil lineage decisions": func(t *testing.T) (*artifacts.AccountCertificate, *artifacts.AccountCertificate) {
			t.Helper()

			pair := depthOneSuccessor(t)
			prev, next := pair.prev, pair.next
			next.Lineage[1].Acceptances[0].Acceptance = nil

			return prev, next
		},
	}

	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			prev, next := build(t)

			var result artifacts.VerifyResult

			require.NotPanics(t, func() { result = artifacts.VerifySuccessor(prev, next, verifySet()) })
			require.False(t, result.OK())
			require.Equal(t, successorCheckNames(), checkNames(result))

			for _, c := range result.Checks {
				if !c.Passed {
					require.NotEmpty(t, c.Detail, "check %q failed without saying why", c.Name)
				}
			}
		})
	}
}

// TestVerifySuccessorRefusesAnEmptyPredecessorLineage: a layout-2
// predecessor without a lineage has no version for the successor's to
// extend; an empty list is a prefix of every list and must not pass as one.
func TestVerifySuccessorRefusesAnEmptyPredecessorLineage(t *testing.T) {
	t.Parallel()

	pair := depthOneSuccessor(t)
	prev, next := pair.prev, pair.next
	prev.Lineage = nil

	c := checkNamed(t, artifacts.VerifySuccessor(prev, next, verifySet()), "predecessor lineage is a proper prefix")
	require.False(t, c.Passed)
	require.NotEmpty(t, c.Detail)
}

// TestVerifySuccessorRefusesAMissingAttestationForASeat: a successor whose
// key attestations leave a seat uncovered cannot say how that seat's share
// came to be, so the origin and share checks refuse it as well as Verify.
func TestVerifySuccessorRefusesAMissingAttestationForASeat(t *testing.T) {
	t.Parallel()

	pair := depthOneSuccessor(t)
	prev, next := pair.prev, pair.next
	next.KeyAttestations = next.KeyAttestations[1:]

	result := artifacts.VerifySuccessor(prev, next, verifySet())
	require.False(t, checkNamed(t, result, "origins match holder changes").Passed)
	require.False(t, checkNamed(t, result, "own public shares are unchanged").Passed)
}
