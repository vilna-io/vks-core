package artifacts_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"
)

// attributedBackupAttestation pairs a with the demo identity public key of
// its signer.
func attributedBackupAttestation(
	t *testing.T, a *artifacts.BackupAttestation,
) artifacts.AttributedBackupAttestation {
	t.Helper()

	priv, ok := demoSignerPrivateKeys(t)[a.SignerID]
	require.True(t, ok, "no demo key for signer %s", a.SignerID)

	return artifacts.AttributedBackupAttestation{Attestation: a, IdentityPublicKey: publicOf(t, priv)}
}

// demoRoundAttestations is the demo round confirmed by all holders: each of
// the three demo holders of demoVaultV2 attests the same two copies, in
// participant order.
func demoRoundAttestations(t *testing.T) []artifacts.AttributedBackupAttestation {
	t.Helper()

	out := make([]artifacts.AttributedBackupAttestation, 0, len(demoVaultV2().Participants))
	for _, participant := range demoVaultV2().Participants {
		out = append(out, attributedBackupAttestation(t, demoBackupAttestation(t, participant.SignerID)))
	}

	return out
}

// editedLimitsAttestation is the limits signer's demo attestation edited by
// edit and signed again with the limits signer's own key.
func editedLimitsAttestation(
	t *testing.T, edit func(*artifacts.BackupAttestation),
) artifacts.AttributedBackupAttestation {
	t.Helper()

	a := demoBackupAttestationFields(t, demoLimitsID())
	a.Version = artifacts.BackupAttestationVersion
	edit(&a)
	resignBackupAttestation(t, &a, demoSignerPrivateKeys(t)[demoLimitsID()])

	return attributedBackupAttestation(t, &a)
}

// withLimits replaces the limits signer's attestation (participant 1) of the
// honest round.
func withLimits(t *testing.T, limits artifacts.AttributedBackupAttestation) []artifacts.AttributedBackupAttestation {
	t.Helper()

	round := demoRoundAttestations(t)
	require.Equal(t, demoLimitsID(), round[1].Attestation.SignerID)
	round[1] = limits

	return round
}

func TestConfirmBackupRoundReturnsTheCommonCopies(t *testing.T) {
	t.Parallel()

	round := demoRoundAttestations(t)

	got, err := artifacts.ConfirmBackupRound(demoVaultV2(), demoAccountID(), demoRoundID(), demoKeySetHash(t), round)
	require.NoError(t, err)
	require.Equal(t, demoRoundBackups(t), got)

	got[0].BackupHash = ""
	require.Equal(t, demoRoundBackups(t), round[0].Attestation.Backups, "the result is the caller's own copy")

	for _, order := range [][]int{{2, 1, 0}, {1, 2, 0}} {
		permuted := make([]artifacts.AttributedBackupAttestation, 0, len(round))
		for _, i := range order {
			permuted = append(permuted, demoRoundAttestations(t)[i])
		}

		got, err = artifacts.ConfirmBackupRound(demoVaultV2(), demoAccountID(), demoRoundID(), demoKeySetHash(t),
			permuted)
		require.NoError(t, err, "order %v", order)
		require.Equal(t, demoRoundBackups(t), got, "order %v", order)
	}
}

func TestConfirmBackupRoundRejects(t *testing.T) {
	t.Parallel()

	stranger, strangerPriv := newHolder(t, 0x30)
	ownerPub := publicOf(t, demoSignerPrivateKeys(t)[demoOwnerID()])

	strangerAttestation := demoBackupAttestationFields(t, stranger.SignerID)
	strangerAttestation.Version = artifacts.BackupAttestationVersion
	resignBackupAttestation(t, &strangerAttestation, strangerPriv)

	secondByOwner := demoBackupAttestationFields(t, demoOwnerID())
	secondByOwner.CreatedAtUnixMs++

	secondOwner, err := artifacts.NewBackupAttestation(demoSignerPrivateKeys(t)[demoOwnerID()], secondByOwner)
	require.NoError(t, err)

	otherVersion := demoVaultV2()
	otherVersion.ExpiresAtUnixMs++

	type confirm struct {
		version      artifacts.VaultManifest
		account      uuid.UUID
		round        uuid.UUID
		keySetHash   string
		attestations []artifacts.AttributedBackupAttestation
		want         error
	}

	honest := func(attestations []artifacts.AttributedBackupAttestation, want error) confirm {
		return confirm{
			version: demoVaultV2(), account: demoAccountID(), round: demoRoundID(), keySetHash: demoKeySetHash(t),
			attestations: attestations, want: want,
		}
	}

	limitsEdited := func(edit func(*artifacts.BackupAttestation)) confirm {
		return honest(withLimits(t, editedLimitsAttestation(t, edit)), artifacts.ErrInvalid)
	}

	cases := map[string]confirm{
		"a holder missing": honest(demoRoundAttestations(t)[:2], artifacts.ErrInvalid),
		"no attestations":  honest(nil, artifacts.ErrInvalid),
		"an attestation from a non-participant": honest(append(demoRoundAttestations(t),
			artifacts.AttributedBackupAttestation{
				Attestation: &strangerAttestation, IdentityPublicKey: publicOf(t, strangerPriv),
			}), artifacts.ErrInvalid),
		"two attestations by one holder": honest(append(demoRoundAttestations(t),
			attributedBackupAttestation(t, secondOwner)), artifacts.ErrInvalid),
		"a differing key-set hash": limitsEdited(func(a *artifacts.BackupAttestation) {
			a.KeySetHash = demoVault().Hash()
		}),
		"a differing copy hash": limitsEdited(func(a *artifacts.BackupAttestation) {
			a.Backups[0].BackupHash = demoVault().Hash()
		}),
		"one copy fewer": limitsEdited(func(a *artifacts.BackupAttestation) { a.Backups = a.Backups[:1] }),
		"another round":  limitsEdited(func(a *artifacts.BackupAttestation) { a.RoundID = testUUID(t, 0x73) }),
		"another account": limitsEdited(func(a *artifacts.BackupAttestation) {
			a.AccountID = testUUID(t, 0x72)
		}),
		"another version hash": limitsEdited(func(a *artifacts.BackupAttestation) {
			a.VaultHash = otherVersion.Hash()
		}),
		"another vault": limitsEdited(func(a *artifacts.BackupAttestation) { a.VaultID = testUUID(t, 0x71) }),
		"an attestation that is not well formed": limitsEdited(func(a *artifacts.BackupAttestation) {
			a.Backups = nil
		}),
		"every holder lists a seat the version lacks": honest(func() []artifacts.AttributedBackupAttestation {
			out := make([]artifacts.AttributedBackupAttestation, 0, 3)
			for _, participant := range demoVaultV2().Participants {
				a := demoBackupAttestationFields(t, participant.SignerID)
				a.Backups[1].Seat = demoSeat(9)
				signed, signErr := artifacts.NewBackupAttestation(demoSignerPrivateKeys(t)[participant.SignerID], a)
				require.NoError(t, signErr)
				out = append(out, attributedBackupAttestation(t, signed))
			}

			return out
		}(), artifacts.ErrInvalid),
		"the caller's round is another": func() confirm {
			c := honest(demoRoundAttestations(t), artifacts.ErrInvalid)
			c.round = testUUID(t, 0x73)

			return c
		}(),
		"the caller's account is another": func() confirm {
			c := honest(demoRoundAttestations(t), artifacts.ErrInvalid)
			c.account = testUUID(t, 0x72)

			return c
		}(),
		"the caller's key set is another": func() confirm {
			c := honest(demoRoundAttestations(t), artifacts.ErrInvalid)
			c.keySetHash = demoVault().Hash()

			return c
		}(),
		"another version of the vault": func() confirm {
			c := honest(demoRoundAttestations(t), artifacts.ErrInvalid)
			c.version = otherVersion

			return c
		}(),
		"an invalid version": func() confirm {
			c := honest(demoRoundAttestations(t), artifacts.ErrInvalid)
			c.version.ExpiresAtUnixMs = c.version.CreatedAtUnixMs

			return c
		}(),
		"a forged signature": honest(withLimits(t, func() artifacts.AttributedBackupAttestation {
			limits := attributedBackupAttestation(t, demoBackupAttestation(t, demoLimitsID()))
			limits.Attestation.IdentitySignature[0] ^= 0xff

			return limits
		}()), artifacts.ErrSignatureInvalid),
		"an identity key whose fingerprint is not the holder's": honest(withLimits(t,
			artifacts.AttributedBackupAttestation{
				Attestation: demoBackupAttestation(t, demoLimitsID()), IdentityPublicKey: ownerPub,
			}), artifacts.ErrSignatureInvalid),
		"signed by a key the version does not record": honest(
			withLimits(t, func() artifacts.AttributedBackupAttestation {
				a := demoBackupAttestationFields(t, demoLimitsID())
				a.Version = artifacts.BackupAttestationVersion
				resignBackupAttestation(t, &a, strangerPriv)

				return artifacts.AttributedBackupAttestation{
					Attestation:       &a,
					IdentityPublicKey: publicOf(t, strangerPriv),
				}
			}()),
			artifacts.ErrSignatureInvalid,
		),
		"no identity key": honest(withLimits(t, artifacts.AttributedBackupAttestation{
			Attestation: demoBackupAttestation(t, demoLimitsID()), IdentityPublicKey: nil,
		}), artifacts.ErrInvalid),
		// The version records the fingerprint of a malformed key, so only
		// the key's own form can refuse it before its signature is read.
		"a malformed identity key with the recorded fingerprint": func() confirm {
			malformed := publicOf(t, demoSignerPrivateKeys(t)[demoOwnerID()])[:31]
			version := malformedOwnerKeyVault(t, malformed)
			c := honest(roundOver(t, version), artifacts.ErrInvalid)
			c.version = version
			c.attestations[0].IdentityPublicKey = malformed

			return c
		}(),
		// Every attestation names the invalid version's own hash, so only
		// the version's validity refuses the round.
		"an invalid version the attestations name": func() confirm {
			version := invalidWindowVault()
			c := honest(roundOver(t, version), artifacts.ErrInvalid)
			c.version = version

			return c
		}(),
		"a nil attestation": honest(withLimits(t, artifacts.AttributedBackupAttestation{
			Attestation: nil, IdentityPublicKey: publicOf(t, demoSignerPrivateKeys(t)[demoLimitsID()]),
		}), artifacts.ErrInvalid),
	}

	for name, tc := range cases {
		got, err := artifacts.ConfirmBackupRound(tc.version, tc.account, tc.round, tc.keySetHash, tc.attestations)
		require.ErrorIs(t, err, tc.want, name)
		require.Nil(t, got, name)

		if !errors.Is(tc.want, artifacts.ErrSignatureInvalid) {
			require.NotErrorIs(t, err, artifacts.ErrSignatureInvalid, name)
		}
	}
}

// invalidWindowVault is demoVaultV2 with an empty acceptance window, which
// Validate refuses.
func invalidWindowVault() artifacts.VaultManifest {
	version := demoVaultV2()
	version.ExpiresAtUnixMs = version.CreatedAtUnixMs

	return version
}

// roundOver is the demo round's attestations by the holders of version,
// each naming version's own hash and signed without validating version.
func roundOver(t *testing.T, version artifacts.VaultManifest) []artifacts.AttributedBackupAttestation {
	t.Helper()

	out := make([]artifacts.AttributedBackupAttestation, 0, len(version.Participants))
	for _, participant := range version.Participants {
		a := demoBackupAttestationFields(t, participant.SignerID)
		a.VaultHash = version.Hash()
		signed, err := artifacts.NewBackupAttestation(demoSignerPrivateKeys(t)[participant.SignerID], a)
		require.NoError(t, err)
		out = append(out, attributedBackupAttestation(t, signed))
	}

	return out
}

// newcomerBackup is a backup of seat 1 by newcomer in version, the
// replacement of demoVaultV2 that gave newcomer that seat.
func newcomerBackup(
	t *testing.T, newcomer artifacts.Participant, priv identity.PrivateKey, version artifacts.VaultManifest,
) *artifacts.ShareBackup {
	t.Helper()

	fields := demoShareBackupFields(t, demoOwnerID(), demoSeat(1))
	fields.SignerID = newcomer.SignerID
	fields.VaultHash = version.Hash()
	fields.OwnPublicShare = ownShare(t, 7)

	b, err := artifacts.NewShareBackup(priv, fields)
	require.NoError(t, err)

	return b
}

func TestCheckBackupForRound(t *testing.T) {
	t.Parallel()

	keys := demoSignerPrivateKeys(t)
	ownerPub, limitsPub := publicOf(t, keys[demoOwnerID()]), publicOf(t, keys[demoLimitsID()])
	cert := demoCertificateV2(t)
	require.Equal(t, demoVaultV2().Hash(), cert.VaultHash)

	honest := demoShareBackup(t, demoOwnerID(), demoSeat(1))
	require.NoError(t, artifacts.CheckBackupForRound(
		honest, ownerPub, demoVaultV2(), cert, demoRoundID(), demoKeySetHash(t)))

	newcomer, newcomerPriv := newHolder(t, 0x50)
	replaced := replaceWith(t, demoVaultV2(), demoSeat(1), newcomer)
	require.NoError(t, replaced.Validate())

	byNewcomer := newcomerBackup(t, newcomer, newcomerPriv, replaced)

	certOnReplaced := *cert
	certOnReplaced.VaultManifest = replaced
	require.NoError(t, artifacts.CheckBackupForRound(
		byNewcomer, publicOf(t, newcomerPriv), replaced, &certOnReplaced, demoRoundID(), demoKeySetHash(t)),
		"the newcomer's copy passes once the certificate names it on the seat")

	// edited returns the owner's honest backup edited by edit and signed
	// again with the owner's key.
	edited := func(edit func(*artifacts.ShareBackup)) *artifacts.ShareBackup {
		b := demoShareBackupFields(t, demoOwnerID(), demoSeat(1))
		b.Version = artifacts.ShareBackupVersion
		edit(&b)
		resignShareBackup(t, &b, keys[demoOwnerID()])

		return &b
	}

	otherAccount := *cert
	otherAccount.AccountID = testUUID(t, 0x72)

	otherVersion := demoVaultV2()
	otherVersion.ExpiresAtUnixMs++

	invalidVersion := invalidWindowVault()
	_, strangerPriv := newHolder(t, 0x30)

	corrupted := *demoShareBackup(t, demoOwnerID(), demoSeat(1))
	corrupted.IdentitySignature[0] ^= 0xff

	type check struct {
		b          *artifacts.ShareBackup
		pub        identity.PublicKey
		version    artifacts.VaultManifest
		cert       *artifacts.AccountCertificate
		round      uuid.UUID
		keySetHash string
		want       error
	}

	base := func(b *artifacts.ShareBackup) check {
		return check{
			b: b, pub: ownerPub, version: demoVaultV2(), cert: cert, round: demoRoundID(),
			keySetHash: demoKeySetHash(t), want: artifacts.ErrInvalid,
		}
	}

	with := func(c check, edit func(*check)) check {
		edit(&c)

		return c
	}

	cases := map[string]check{
		"a signer not holding that seat in the version": with(base(demoShareBackup(t, demoLimitsID(), demoSeat(1))),
			func(c *check) { c.pub = limitsPub }),
		"a signer holding the seat in the version but not in the certificate": with(base(byNewcomer),
			func(c *check) { c.pub, c.version = publicOf(t, newcomerPriv), replaced }),
		"another round": with(base(honest), func(c *check) { c.round = testUUID(t, 0x73) }),
		"another round in the copy": base(edited(func(b *artifacts.ShareBackup) {
			b.RoundID = testUUID(t, 0x73)
		})),
		"another key-set hash": with(base(honest), func(c *check) { c.keySetHash = demoVault().Hash() }),
		"another version hash": base(edited(func(b *artifacts.ShareBackup) {
			b.VaultHash = otherVersion.Hash()
		})),
		"another version": with(base(honest), func(c *check) { c.version = otherVersion }),
		"another vault": base(edited(func(b *artifacts.ShareBackup) {
			b.VaultID = testUUID(t, 0x71)
		})),
		"a certificate of another account": with(base(honest), func(c *check) { c.cert = &otherAccount }),
		"a nil certificate":                with(base(honest), func(c *check) { c.cert = nil }),
		"a nil copy":                       base(nil),
		"an invalid version":               with(base(honest), func(c *check) { c.version = invalidVersion }),
		"a copy that is not well formed": base(edited(func(b *artifacts.ShareBackup) {
			b.Ciphertext = nil
		})),
		"pub not the holder's fingerprint": with(base(honest), func(c *check) {
			c.pub, c.want = limitsPub, artifacts.ErrSignatureInvalid
		}),
		"no identity key": with(base(honest), func(c *check) { c.pub = nil }),
		"a malformed identity key with the recorded fingerprint": func() check {
			malformed := ownerPub[:31]
			version := malformedOwnerKeyVault(t, malformed)

			return with(base(edited(func(b *artifacts.ShareBackup) { b.VaultHash = version.Hash() })),
				func(c *check) { c.pub, c.version = malformed, version })
		}(),
		"signed by a key the version does not record": with(base(func() *artifacts.ShareBackup {
			b := demoShareBackupFields(t, demoOwnerID(), demoSeat(1))
			b.Version = artifacts.ShareBackupVersion
			resignShareBackup(t, &b, strangerPriv)

			return &b
		}()), func(c *check) { c.pub, c.want = publicOf(t, strangerPriv), artifacts.ErrSignatureInvalid }),
		"an invalid version the copy names": with(base(edited(func(b *artifacts.ShareBackup) {
			b.VaultHash = invalidWindowVault().Hash()
		})), func(c *check) { c.version = invalidWindowVault() }),
		"a corrupted signature": with(base(&corrupted), func(c *check) { c.want = artifacts.ErrSignatureInvalid }),
	}

	for name, tc := range cases {
		err := artifacts.CheckBackupForRound(tc.b, tc.pub, tc.version, tc.cert, tc.round, tc.keySetHash)
		require.ErrorIs(t, err, tc.want, name)

		if !errors.Is(tc.want, artifacts.ErrSignatureInvalid) {
			require.NotErrorIs(t, err, artifacts.ErrSignatureInvalid, name)
		}
	}
}
