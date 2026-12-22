package artifacts_test

import (
	"bytes"
	"crypto/ed25519"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
)

// demoSeatBaseString is the id every demo seat is derived from; its last
// byte is replaced by the seat number, so every byte value names a distinct,
// valid seat.
const demoSeatBaseString = "019d0000-0000-7000-8000-0000000c0000"

// demoSeat returns seat number n of the demo fixtures.
func demoSeat(n byte) string {
	id := uuid.MustParse(demoSeatBaseString)
	id[15] = n

	return artifacts.NewSeat(id)
}

// demoVaultV2 is the demo vault in layout 2: the same three participants,
// rule and window as demoVault, with seats 1, 2 and 3 held by the owner, the
// limits signer and the manager, as the first version of its lineage.
func demoVaultV2() artifacts.VaultManifest {
	vault := demoVault()
	vault.Version = artifacts.VaultManifestVersion2
	vault.Sequence = 0
	vault.PreviousVaultHash = ""
	vault.Change = artifacts.ChangeCreated
	vault.Participants = append([]artifacts.Participant(nil), vault.Participants...)

	for i := range vault.Participants {
		vault.Participants[i].Seat = demoSeat(byte(i + 1))
	}

	return vault
}

// newHolder returns a fresh participant numbered seed with deterministic keys:
// its identity key pair and the fingerprint of a deterministic encryption
// key. Its seat is left empty for the caller to assign.
//
//nolint:unparam // the private key lets a test sign as the new holder
func newHolder(t *testing.T, seed byte) (artifacts.Participant, identity.PrivateKey) {
	t.Helper()

	pub, priv := keypairFromSeed(t, seed)

	encryptionPub, _, err := envelope.GenerateEncryptionKey(bytes.NewReader(bytes.Repeat([]byte{seed}, 32)))
	require.NoError(t, err)

	return artifacts.Participant{
		SignerID:                 testUUID(t, seed),
		Seat:                     "",
		IdentityKeyFingerprint:   pub.Fingerprint(),
		EncryptionKeyFingerprint: encryptionPub.Fingerprint(),
	}, priv
}

// oneDayMs is one day in milliseconds, the acceptance window of a
// replacement built by replaceSeats.
const oneDayMs int64 = 24 * 60 * 60 * 1000

// vaultWithRule returns a layout-2 created vault of required+optional
// participants: participant i is newHolder(t, 0x20+i) on seat
// demoSeat(0x20+i), the first required of them are required and the rest
// optional, with threshold optional signers needed.
func vaultWithRule(t *testing.T, required, optional, threshold int) artifacts.VaultManifest {
	t.Helper()

	vault := demoVaultV2()
	vault.Participants = nil
	vault.AccessRule = accessrule.Rule{Required: nil, Optional: nil, Threshold: threshold}

	for i := range required + optional {
		holder, _ := newHolder(t, byte(0x20+i))
		holder.Seat = demoSeat(byte(0x20 + i))
		vault.Participants = append(vault.Participants, holder)

		if i < required {
			vault.AccessRule.Required = append(vault.AccessRule.Required, holder.SignerID)
		} else {
			vault.AccessRule.Optional = append(vault.AccessRule.Optional, holder.SignerID)
		}
	}

	require.NoError(t, vault.Validate())

	return vault
}

// replaceSeats returns the replacement that follows base: one sequence
// deeper, naming base's hash, with the holder of each seat in bySeat replaced
// by newHolder(t, seed) on the same seat. It is replaceHolders with seeded
// holders.
func replaceSeats(t *testing.T, base artifacts.VaultManifest, bySeat map[string]byte) artifacts.VaultManifest {
	t.Helper()

	holders := make(map[string]artifacts.Participant, len(bySeat))

	for seat, seed := range bySeat {
		holders[seat], _ = newHolder(t, seed)
	}

	return replaceHolders(t, base, holders)
}

// replaceWith is replaceHolders for one seat.
func replaceWith(
	t *testing.T, base artifacts.VaultManifest, seat string, holder artifacts.Participant,
) artifacts.VaultManifest {
	t.Helper()

	return replaceHolders(t, base, map[string]artifacts.Participant{seat: holder})
}

// replaceHolders returns the replacement that follows base: one sequence
// deeper, naming base's hash, with the holder of each seat in bySeat replaced
// by the given participant on the same seat. The access rule is rewritten
// through the seat, so the new holder takes the old one's role, and the
// participants and the rule's member lists are re-sorted by signer id.
// Seats are named rather than indexed because that re-sorting moves
// participants. A layout-1 base keeps its derived seats. The window opens 1 ms after base's and lasts one day.
func replaceHolders(
	t *testing.T, base artifacts.VaultManifest, bySeat map[string]artifacts.Participant,
) artifacts.VaultManifest {
	t.Helper()

	next := base
	next.Version = artifacts.VaultManifestVersion2
	next.Sequence = base.Sequence + 1
	next.PreviousVaultHash = base.Hash()
	next.Change = artifacts.ChangeReplacement
	next.Participants = make([]artifacts.Participant, 0, len(base.Participants))

	renamed := map[uuid.UUID]uuid.UUID{}

	for _, participant := range base.Participants {
		seat, ok := base.SeatOf(participant.SignerID)
		require.True(t, ok)

		participant.Seat = seat

		if holder, replace := bySeat[seat]; replace {
			holder.Seat = seat
			renamed[participant.SignerID] = holder.SignerID
			participant = holder
		}

		next.Participants = append(next.Participants, participant)
	}

	slices.SortFunc(next.Participants, func(a, b artifacts.Participant) int {
		return bytes.Compare(a.SignerID[:], b.SignerID[:])
	})

	rename := func(ids []uuid.UUID) []uuid.UUID {
		out := make([]uuid.UUID, len(ids))
		for i, id := range ids {
			out[i] = id
			if to, ok := renamed[id]; ok {
				out[i] = to
			}
		}

		return out
	}

	next.AccessRule = accessrule.Rule{
		Required:  rename(base.AccessRule.Required),
		Optional:  rename(base.AccessRule.Optional),
		Threshold: base.AccessRule.Threshold,
	}.Canonicalize()
	next.CreatedAtUnixMs = base.CreatedAtUnixMs + 1
	next.ExpiresAtUnixMs = next.CreatedAtUnixMs + oneDayMs

	return next
}

// publicOf returns the identity public key of priv.
func publicOf(t *testing.T, priv identity.PrivateKey) identity.PublicKey {
	t.Helper()

	pub, ok := ed25519.PrivateKey(priv).Public().(ed25519.PublicKey)
	require.True(t, ok)

	return identity.PublicKey(pub)
}

// signedDecision returns signerID's signed decision on m, made 1 ms after
// m opened, with the identity public key that signed it.
func signedDecision(
	t *testing.T, m artifacts.VaultManifest, signerID uuid.UUID, priv identity.PrivateKey, decision artifacts.Decision,
) artifacts.SignedVaultDecision {
	t.Helper()

	acceptance, err := artifacts.NewVaultAcceptance(priv, m.Hash(), signerID, decision, m.CreatedAtUnixMs+1)
	require.NoError(t, err)

	return artifacts.SignedVaultDecision{Acceptance: acceptance, IdentityPublicKey: publicOf(t, priv)}
}

// acceptAll returns every participant's signed acceptance of version, in
// participant order, which Validate makes ascending by signer id. keys must
// hold the identity private key of every participant.
func acceptAll(
	t *testing.T, version artifacts.VaultManifest, keys map[uuid.UUID]identity.PrivateKey,
) []artifacts.SignedVaultDecision {
	t.Helper()

	decisions := make([]artifacts.SignedVaultDecision, 0, len(version.Participants))

	for _, participant := range version.Participants {
		priv, ok := keys[participant.SignerID]
		require.True(t, ok, "no key for participant %s", participant.SignerID)

		decisions = append(
			decisions,
			signedDecision(t, version, participant.SignerID, priv, artifacts.DecisionAccepted),
		)
	}

	return decisions
}

// demoLineage returns the demo vault's lineage of steps+1 versions: entry 0
// is demoVaultV2, and step k replaces the holder of seat demoSeat(2) (k odd)
// or demoSeat(3) (k even) with newHolder(t, 0x40+k). Every version is
// accepted by all its holders. The keys are those of every holder ever used.
func demoLineage(t *testing.T, steps int) ([]artifacts.LineageEntry, map[uuid.UUID]identity.PrivateKey) {
	t.Helper()

	return buildLineage(t, demoVaultV2(), steps, demoSeat(2), demoSeat(3), 0x40)
}

// layout1Lineage is demoLineage over a layout-1 root: entry 0 is demoVault
// with no acceptances, and step k replaces the holder of the limits signer's
// derived seat (k odd) or the manager's (k even) with newHolder(t, 0x60+k).
// Every later version is layout 2 and keeps the derived seats.
func layout1Lineage(t *testing.T, steps int) ([]artifacts.LineageEntry, map[uuid.UUID]identity.PrivateKey) {
	t.Helper()

	return buildLineage(t, demoVault(), steps,
		artifacts.PartyName(demoLimitsID()), artifacts.PartyName(demoManagerID()), 0x60)
}

func buildLineage(
	t *testing.T, root artifacts.VaultManifest, steps int, oddSeat, evenSeat string, seedBase byte,
) ([]artifacts.LineageEntry, map[uuid.UUID]identity.PrivateKey) {
	t.Helper()

	keys := demoSignerPrivateKeys(t)
	entries := []artifacts.LineageEntry{{Manifest: root, Acceptances: nil}}

	if root.Version == artifacts.VaultManifestVersion2 {
		entries[0].Acceptances = acceptAll(t, root, keys)
	}

	for step := 1; step <= steps; step++ {
		seat := evenSeat
		if step%2 == 1 {
			seat = oddSeat
		}

		holder, priv := newHolder(t, seedBase+byte(step))
		keys[holder.SignerID] = priv

		next := replaceWith(t, entries[step-1].Manifest, seat, holder)
		require.NoError(t, next.Validate())
		entries = append(entries, artifacts.LineageEntry{Manifest: next, Acceptances: acceptAll(t, next, keys)})
	}

	return entries, keys
}

// requireRule asserts that err is a *SuccessorError naming want and that it
// is in the ErrInvalid class.
func requireRule(t *testing.T, err error, want artifacts.SuccessorRule) {
	t.Helper()

	var se *artifacts.SuccessorError
	require.ErrorAs(t, err, &se)
	require.Equal(t, want, se.Rule, "%v", err)
	require.ErrorIs(t, err, artifacts.ErrInvalid)
}

// signedLineage is a vault lineage together with the identity private key of
// every holder any of its versions ever named.
type signedLineage struct {
	entries []artifacts.LineageEntry
	keys    map[uuid.UUID]identity.PrivateKey
}

// lineageOf pairs entries with keys.
func lineageOf(entries []artifacts.LineageEntry, keys map[uuid.UUID]identity.PrivateKey) signedLineage {
	return signedLineage{entries: entries, keys: keys}
}

// returningHolderChainOn is the four-version demo lineage in which the
// demo limits signer, which left seat demoSeat(2) at depth 1, returns at
// depth 3 on seat. Every version is accepted by all its holders, and every
// neighbouring pair passes CheckSuccessor: only freshness across the whole
// lineage refuses it.
func returningHolderChainOn(t *testing.T, seat string) signedLineage {
	t.Helper()

	entries, keys := demoLineage(t, 2)
	former := demoVaultV2().Participants[1]
	require.Equal(t, demoLimitsID(), former.SignerID)

	third := replaceWith(t, entries[2].Manifest, seat, former)
	require.NoError(t, artifacts.CheckSuccessor(entries[2].Manifest, third), "the neighbour check alone passes")

	chain := append(slices.Clone(entries),
		artifacts.LineageEntry{Manifest: third, Acceptances: acceptAll(t, third, keys)})

	return lineageOf(chain, keys)
}

// returningHolderChain is returningHolderChainOn the holder's own former
// seat, demoSeat(2).
func returningHolderChain(t *testing.T) signedLineage {
	t.Helper()

	return returningHolderChainOn(t, demoSeat(2))
}

// certV2Spec says how certificateFromSpec builds a layout-2 certificate.
// The zero value of every optional field keeps the honest default.
type certV2Spec struct {
	lineage signedLineage
	// signingKeys signs the key attestations, activation attestations and
	// acceptances; nil means the lineage's keys.
	signingKeys map[uuid.UUID]identity.PrivateKey
	keyEpoch    uint64
	// previous is the certificate's PreviousCertificateHash, and the base of
	// every attestation whose origin is not dkg.
	previous string
	origin   artifacts.KeyOrigin
	// editHeader runs on the certificate after its header is filled in and
	// before anything is signed over it, so every signature binds the edit.
	editHeader func(c *artifacts.AccountCertificate)
	// editAttestation runs on each key attestation before it is signed.
	editAttestation func(i int, a *artifacts.KeyAttestation)
	draft           bool
}

// dkgSpec is the spec of a fresh account's first certificate over l.
func dkgSpec(l signedLineage) certV2Spec {
	return certV2Spec{
		lineage: l, signingKeys: nil, keyEpoch: 0, previous: "", origin: artifacts.KeyOriginDKG,
		editHeader: nil, editAttestation: nil, draft: false,
	}
}

// carriedSpec is the spec of a later certificate over l at key epoch 1 whose
// holders all carry their shares from the certificate previous.
func carriedSpec(l signedLineage, previous string) certV2Spec {
	spec := dkgSpec(l)
	spec.keyEpoch = 1
	spec.previous = previous
	spec.origin = artifacts.KeyOriginCarried

	return spec
}

// certificateFromSpec builds a complete, correctly signed layout-2
// certificate of the demo account whose version is the last lineage entry:
// one key attestation per holder on its seat (own share (i+2)·G for
// participant i), one activation test per minimal quorum and, unless the
// spec is a draft, one acceptance per holder.
func certificateFromSpec(t *testing.T, spec certV2Spec) *artifacts.AccountCertificate {
	t.Helper()

	keys := spec.signingKeys
	if keys == nil {
		keys = spec.lineage.keys
	}

	cert := certificateV2Header(t, spec)
	if spec.editHeader != nil {
		spec.editHeader(cert)
	}

	for i, participant := range cert.VaultManifest.Participants {
		seat, _ := cert.VaultManifest.SeatOf(participant.SignerID)

		base := spec.previous
		if spec.origin == artifacts.KeyOriginDKG {
			base = ""
		}

		a := &artifacts.KeyAttestation{
			Version: artifacts.KeyAttestationVersion, AccountID: cert.AccountID,
			AccountManifestHash: cert.AccountManifestHash, KeyEpoch: cert.KeyEpoch, AttemptID: cert.DKGAttemptID,
			PublicKey: freshAccountPub(t), Address: cert.Address, SignerID: participant.SignerID, Seat: seat,
			OwnPublicShare: ownShare(t, int64(i+2)), Origin: spec.origin, BaseCertificateHash: base,
			IdentityPublicKey: nil, CreatedAtUnixMs: demoCreatedAtUnixMs, IdentitySignature: nil,
		}
		if spec.editAttestation != nil {
			spec.editAttestation(i, a)
		}

		signKeyAttestationWith(t, a, keys[a.SignerID])
		cert.KeyAttestations = append(cert.KeyAttestations, a)
	}

	quorums, err := cert.VaultManifest.AccessRule.MinimalQuorums()
	require.NoError(t, err)

	for i, quorum := range quorums {
		cert.ActivationTests = append(cert.ActivationTests, demoActivationTest(t, cert, keys, i, quorum))
	}

	if !spec.draft {
		cert.Acceptances = acceptCertificate(t, cert, keys)
	}

	return cert
}

// certificateV2Header fills in everything of a layout-2 certificate that
// nothing is signed over yet.
func certificateV2Header(t *testing.T, spec certV2Spec) *artifacts.AccountCertificate {
	t.Helper()

	require.NotEmpty(t, spec.lineage.entries)

	vault := spec.lineage.entries[len(spec.lineage.entries)-1].Manifest
	account := demoAccountManifestFor(vault.Hash())
	account.KeyEpoch = spec.keyEpoch

	return &artifacts.AccountCertificate{
		Version:                 artifacts.AccountCertificateVersion2,
		AccountID:               demoAccountID(),
		VaultManifest:           vault,
		VaultHash:               vault.Hash(),
		AccountManifest:         account,
		AccountManifestHash:     account.Hash(),
		KeyEpoch:                account.KeyEpoch,
		DKGAttemptID:            demoAttemptID(),
		PublicKey:               freshAccountPub(t),
		Address:                 demoAddress,
		DKGAttestations:         nil,
		ActivationTests:         nil,
		Acceptances:             nil,
		CreatedAtUnixMs:         demoCreatedAtUnixMs,
		KeyAttestations:         nil,
		PreviousCertificateHash: spec.previous,
		Lineage:                 slices.Clone(spec.lineage.entries),
	}
}

// signKeyAttestationWith embeds priv's public key in a and signs a's
// canonical bytes with priv, without validating anything, so a test can
// produce a correctly signed attestation of a hostile value.
func signKeyAttestationWith(t *testing.T, a *artifacts.KeyAttestation, priv identity.PrivateKey) {
	t.Helper()

	require.NotNil(t, priv, "no identity key for signer %s", a.SignerID)

	a.Version = artifacts.KeyAttestationVersion
	a.IdentityPublicKey = publicOf(t, priv)

	sig, err := identity.Sign(priv, canonical.DomainKeyAttestation, a.Canonical())
	require.NoError(t, err)

	a.IdentitySignature = sig
}

// acceptCertificate signs one acceptance per holder of cert's version over
// cert's own hash.
func acceptCertificate(
	t *testing.T, cert *artifacts.AccountCertificate, keys map[uuid.UUID]identity.PrivateKey,
) []*artifacts.CertificateAcceptance {
	t.Helper()

	certHash := cert.Hash()
	acceptances := make([]*artifacts.CertificateAcceptance, 0, len(cert.VaultManifest.Participants))

	for _, participant := range cert.VaultManifest.Participants {
		acc, err := artifacts.NewCertificateAcceptance(keys[participant.SignerID], artifacts.CertificateAcceptance{
			Version:             0,
			SignerID:            participant.SignerID,
			AccountID:           cert.AccountID,
			AccountManifestHash: cert.AccountManifestHash,
			KeyEpoch:            cert.KeyEpoch,
			CertificateHash:     certHash,
			CreatedAtUnixMs:     demoCreatedAtUnixMs,
			IdentitySignature:   nil,
		})
		require.NoError(t, err)

		acceptances = append(acceptances, acc)
	}

	return acceptances
}

// certificateOverLineage is a fresh account's complete, signed first
// certificate whose version is the last entry of l.
func certificateOverLineage(t *testing.T, l signedLineage) *artifacts.AccountCertificate {
	t.Helper()

	return certificateFromSpec(t, dkgSpec(l))
}

// demoCertificateV2Draft is demoCertificateV2 without its acceptances.
func demoCertificateV2Draft(t *testing.T) *artifacts.AccountCertificate {
	t.Helper()

	spec := dkgSpec(lineageOf(demoLineage(t, 0)))
	spec.draft = true

	return certificateFromSpec(t, spec)
}

// demoCertificateV2 is the demo account's layout-2 certificate over the
// demo vault's first layout-2 version: three key attestations from the key
// generation, one activation test per minimal quorum, three acceptances. The
// vector file certificate_v2.json records it.
func demoCertificateV2(t *testing.T) *artifacts.AccountCertificate {
	t.Helper()

	return certificateOverLineage(t, lineageOf(demoLineage(t, 0)))
}

// demoCertificateV2OverLayout1 is a new account in an existing layout-1
// vault, certified in layout 2: the lineage is the layout-1 demo vault alone,
// with no acceptances, and every seat is derived from its holder's signer id.
func demoCertificateV2OverLayout1(t *testing.T) *artifacts.AccountCertificate {
	t.Helper()

	return certificateOverLineage(t, lineageOf(layout1Lineage(t, 0)))
}

// requireOnlyCheckFails asserts that name is the one check of cert's Verify
// that fails.
func requireOnlyCheckFails(t *testing.T, cert *artifacts.AccountCertificate, name string) {
	t.Helper()

	requireCheckFails(t, cert, name)

	for _, c := range cert.Verify(verifySet()).Checks {
		if c.Name != name {
			require.True(t, c.Passed, "check %q failed as well: %s", c.Name, c.Detail)
		}
	}
}
