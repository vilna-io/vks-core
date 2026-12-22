package artifacts_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"
)

// ownShare returns k·G in SEC1 compressed form: a well-formed public share
// whose discrete logarithm is known, distinct for every k.
func ownShare(t *testing.T, k int64) []byte {
	t.Helper()

	return secp256k1.PrivKeyFromBytes(scalarBytes(byte(k))).PubKey().SerializeCompressed()
}

// scalarBytes is the 32-byte big-endian encoding of a small scalar k.
func scalarBytes(k byte) []byte {
	raw := make([]byte, 32)
	raw[31] = k

	return raw
}

// demoShareScalar is the scalar behind each demo signer's public share.
func demoShareScalar(t *testing.T, signer uuid.UUID) int64 {
	t.Helper()

	scalar, ok := map[uuid.UUID]int64{
		demoOwnerID():   2,
		demoLimitsID():  3,
		demoManagerID(): 4,
	}[signer]
	require.True(t, ok, "no demo share for signer %s", signer)

	return scalar
}

// suiteProfile is the key profile of the demo account's suite.
func suiteProfile(t *testing.T) keyprofile.Profile {
	t.Helper()

	profile, ok := keyprofile.For(demoProtocolBlock().Suite)
	require.True(t, ok)

	return profile
}

// demoKeyAttestation is signer's attestation, on seat, of the demo account's
// key at epoch 0, signed with that signer's demo identity key.
func demoKeyAttestation(
	t *testing.T, signer uuid.UUID, seat string, origin artifacts.KeyOrigin, base string,
) *artifacts.KeyAttestation {
	t.Helper()

	a, err := artifacts.NewKeyAttestation(demoSignerPrivateKeys(t)[signer], artifacts.KeyAttestation{
		AccountID:           demoAccountID(),
		AccountManifestHash: demoAccountManifest().Hash(),
		KeyEpoch:            0,
		AttemptID:           demoAttemptID(),
		PublicKey:           freshAccountPub(t),
		Address:             demoAddress,
		SignerID:            signer,
		Seat:                seat,
		OwnPublicShare:      ownShare(t, demoShareScalar(t, signer)),
		Origin:              origin,
		BaseCertificateHash: base,
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
	})
	require.NoError(t, err)

	return a
}

// resignKeyAttestation signs a's canonical bytes under the key attestation
// domain with the identity key of seed, without validating anything, so a
// test can produce a correctly signed attestation of a value the constructor
// refuses.
func resignKeyAttestation(t *testing.T, a *artifacts.KeyAttestation, seed byte) {
	t.Helper()

	_, priv := keypairFromSeed(t, seed)

	sig, err := identity.Sign(priv, canonical.DomainKeyAttestation, a.Canonical())
	require.NoError(t, err)

	a.IdentitySignature = sig
}

// demoBaseCertificateHash is a well-formed hash standing for the certificate
// a carried or restored key continues.
func demoBaseCertificateHash() string { return demoVault().Hash() }

func TestKeyAttestationVerifies(t *testing.T) {
	t.Parallel()

	for _, origin := range []artifacts.KeyOrigin{
		artifacts.KeyOriginDKG, artifacts.KeyOriginCarried, artifacts.KeyOriginRestored,
	} {
		base := demoBaseCertificateHash()
		if origin == artifacts.KeyOriginDKG {
			base = ""
		}

		a := demoKeyAttestation(t, demoOwnerID(), demoSeat(1), origin, base)

		pub, _ := keypairFromSeed(t, demoOwnerSeed)
		require.Equal(t, artifacts.KeyAttestationVersion, a.Version, origin)
		require.Equal(t, pub, a.IdentityPublicKey, "the constructor derives the embedded key from the signing key")
		require.NoError(t, a.Verify(pub, suiteProfile(t)), origin)
	}
}

func TestKeyAttestationVerifyRejects(t *testing.T) {
	t.Parallel()

	// Each case re-signs the mutated value with the same key, so only the
	// named rule can fail.
	cases := map[string]struct {
		mutate func(*artifacts.KeyAttestation)
		want   error
	}{
		"layout 2":    {func(a *artifacts.KeyAttestation) { a.Version = 2 }, artifacts.ErrUnsupported},
		"nil signer":  {func(a *artifacts.KeyAttestation) { a.SignerID = uuid.Nil }, artifacts.ErrInvalid},
		"nil account": {func(a *artifacts.KeyAttestation) { a.AccountID = uuid.Nil }, artifacts.ErrInvalid},
		"nil attempt": {func(a *artifacts.KeyAttestation) { a.AttemptID = uuid.Nil }, artifacts.ErrInvalid},
		"malformed manifest hash": {
			func(a *artifacts.KeyAttestation) { a.AccountManifestHash = "nope" },
			artifacts.ErrInvalid,
		},
		"compressed account key": {func(a *artifacts.KeyAttestation) {
			a.PublicKey = mustDecodeHex(t, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
		}, artifacts.ErrInvalid},
		"bad seat":   {func(a *artifacts.KeyAttestation) { a.Seat = "party1" }, artifacts.ErrInvalid},
		"empty seat": {func(a *artifacts.KeyAttestation) { a.Seat = "" }, artifacts.ErrInvalid},
		"uncompressed share": {
			func(a *artifacts.KeyAttestation) { a.OwnPublicShare = freshAccountPub(t) },
			artifacts.ErrInvalid,
		},
		"off-curve share": {func(a *artifacts.KeyAttestation) {
			a.OwnPublicShare = append([]byte{0x02}, make([]byte, 32)...)
		}, artifacts.ErrInvalid},
		"unknown origin": {func(a *artifacts.KeyAttestation) { a.Origin = "copied" }, artifacts.ErrInvalid},
		"empty origin":   {func(a *artifacts.KeyAttestation) { a.Origin = "" }, artifacts.ErrInvalid},
		"dkg with a base": {
			func(a *artifacts.KeyAttestation) { a.BaseCertificateHash = demoBaseCertificateHash() },
			artifacts.ErrInvalid,
		},
		"carried without base": {func(a *artifacts.KeyAttestation) {
			a.Origin = artifacts.KeyOriginCarried
		}, artifacts.ErrInvalid},
		"restored without base": {func(a *artifacts.KeyAttestation) {
			a.Origin = artifacts.KeyOriginRestored
		}, artifacts.ErrInvalid},
		"carried with a malformed base": {func(a *artifacts.KeyAttestation) {
			a.Origin = artifacts.KeyOriginCarried
			a.BaseCertificateHash = "sha256:AB"
		}, artifacts.ErrInvalid},
	}

	for name, tc := range cases {
		a := demoKeyAttestation(t, demoOwnerID(), demoSeat(1), artifacts.KeyOriginDKG, "")
		tc.mutate(a)
		resignKeyAttestation(t, a, demoOwnerSeed)
		require.ErrorIs(t, a.Verify(a.IdentityPublicKey, suiteProfile(t)), tc.want, name)
	}
}

// The constructor refuses before signing every value Verify refuses without
// a key profile.
func TestNewKeyAttestationRefusesInvalidFields(t *testing.T) {
	t.Parallel()

	cases := map[string]func(*artifacts.KeyAttestation){
		"nil signer":         func(a *artifacts.KeyAttestation) { a.SignerID = uuid.Nil },
		"nil account":        func(a *artifacts.KeyAttestation) { a.AccountID = uuid.Nil },
		"bad seat":           func(a *artifacts.KeyAttestation) { a.Seat = "party1" },
		"uncompressed share": func(a *artifacts.KeyAttestation) { a.OwnPublicShare = freshAccountPub(t) },
		"unknown origin":     func(a *artifacts.KeyAttestation) { a.Origin = "copied" },
		"dkg with a base":    func(a *artifacts.KeyAttestation) { a.BaseCertificateHash = demoBaseCertificateHash() },
		"carried without base": func(a *artifacts.KeyAttestation) {
			a.Origin = artifacts.KeyOriginCarried
		},
	}

	for name, mutate := range cases {
		a := *demoKeyAttestation(t, demoOwnerID(), demoSeat(1), artifacts.KeyOriginDKG, "")
		mutate(&a)

		got, err := artifacts.NewKeyAttestation(demoSignerPrivateKeys(t)[demoOwnerID()], a)
		require.ErrorIs(t, err, artifacts.ErrInvalid, name)
		require.Nil(t, got, name)
	}
}

func TestKeyAttestationVerifyRefusesANonSecp256k1Profile(t *testing.T) {
	t.Parallel()

	profile, ok := keyprofile.For(protocol.SuiteCBMPCEddsaMPACv1)
	require.True(t, ok)
	require.NotEqual(t, protocol.CurveSecp256k1, profile.Curve())

	a := demoKeyAttestation(t, demoOwnerID(), demoSeat(1), artifacts.KeyOriginDKG, "")
	require.ErrorIs(t, a.Verify(a.IdentityPublicKey, profile), artifacts.ErrUnsupported)
	require.ErrorIs(t, a.Verify(a.IdentityPublicKey, nil), artifacts.ErrUnsupported, "no profile")
}

func TestKeyAttestationSignatureCoversEveryField(t *testing.T) {
	t.Parallel()

	otherPub, _ := keypairFromSeed(t, demoLimitsSeed)

	// Every encoded field except the layout gets another valid value, so
	// the signature is the only thing that can refuse it. The layout is
	// refused before the signature is read; that it is signed at all is
	// shown by the canonical bytes changing.
	flips := map[string]func(*artifacts.KeyAttestation){
		"account_id":            func(a *artifacts.KeyAttestation) { a.AccountID = testUUID(t, 0x71) },
		"account_manifest_hash": func(a *artifacts.KeyAttestation) { a.AccountManifestHash = demoVault().Hash() },
		"key_epoch":             func(a *artifacts.KeyAttestation) { a.KeyEpoch = 1 },
		"attempt_id":            func(a *artifacts.KeyAttestation) { a.AttemptID = testUUID(t, 0x72) },
		"public_key": func(a *artifacts.KeyAttestation) {
			a.PublicKey = secp256k1.PrivKeyFromBytes(scalarBytes(5)).PubKey().SerializeUncompressed()
		},
		"address":               func(a *artifacts.KeyAttestation) { a.Address = "0x0000000000000000000000000000000000000000" },
		"signer_id":             func(a *artifacts.KeyAttestation) { a.SignerID = demoLimitsID() },
		"seat":                  func(a *artifacts.KeyAttestation) { a.Seat = demoSeat(2) },
		"own_public_share":      func(a *artifacts.KeyAttestation) { a.OwnPublicShare = ownShare(t, 9) },
		"origin":                func(a *artifacts.KeyAttestation) { a.Origin = artifacts.KeyOriginRestored },
		"base_certificate_hash": func(a *artifacts.KeyAttestation) { a.BaseCertificateHash = demoAccountManifest().Hash() },
		"identity_public_key":   func(a *artifacts.KeyAttestation) { a.IdentityPublicKey = otherPub },
		"created_at_unix_ms":    func(a *artifacts.KeyAttestation) { a.CreatedAtUnixMs++ },
	}

	signed := demoKeyAttestation(t, demoOwnerID(), demoSeat(1), artifacts.KeyOriginCarried, demoBaseCertificateHash())
	pub := signed.IdentityPublicKey
	require.NoError(t, signed.Verify(pub, suiteProfile(t)))

	for name, flip := range flips {
		a := *signed
		flip(&a)
		require.NotEqual(t, signed.Canonical(), a.Canonical(), name)
		require.ErrorIs(t, a.Verify(pub, suiteProfile(t)), artifacts.ErrSignatureInvalid, name)
	}

	layout := *signed
	layout.Version = 2
	require.NotEqual(t, signed.Canonical(), layout.Canonical(), "version")
	require.ErrorIs(t, layout.Verify(pub, suiteProfile(t)), artifacts.ErrUnsupported, "version")

	require.Len(t, flips, 13, "fourteen encoded fields: the thirteen above and the layout")

	require.ErrorIs(t, signed.Verify(otherPub, suiteProfile(t)), artifacts.ErrSignatureInvalid, "another key")
}

func TestKeyAttestationDecodeRoundTrips(t *testing.T) {
	t.Parallel()

	for _, a := range []*artifacts.KeyAttestation{
		demoKeyAttestation(t, demoOwnerID(), demoSeat(1), artifacts.KeyOriginDKG, ""),
		demoKeyAttestation(t, demoLimitsID(), demoSeat(2), artifacts.KeyOriginRestored, demoBaseCertificateHash()),
	} {
		raw := a.Canonical()

		got, err := artifacts.DecodeKeyAttestation(raw)
		require.NoError(t, err)
		require.Nil(t, got.IdentitySignature, "the signature is not part of the canonical bytes")
		require.Equal(t, raw, got.Canonical())

		got.IdentitySignature = a.IdentitySignature
		require.Equal(t, a, got)
		require.NoError(t, got.Verify(a.IdentityPublicKey, suiteProfile(t)))

		// The decoded value owns its bytes.
		for i := range raw {
			raw[i] = 0
		}

		require.Equal(t, a.Canonical(), got.Canonical())
	}

	valid := demoKeyAttestation(t, demoOwnerID(), demoSeat(1), artifacts.KeyOriginDKG, "").Canonical()

	_, err := artifacts.DecodeKeyAttestation(append(bytes.Clone(valid), 0x00))
	require.ErrorIs(t, err, artifacts.ErrInvalid, "trailing bytes")

	_, err = artifacts.DecodeKeyAttestation(valid[:len(valid)-1])
	require.ErrorIs(t, err, artifacts.ErrInvalid, "truncated")

	layout2 := demoKeyAttestation(t, demoOwnerID(), demoSeat(1), artifacts.KeyOriginDKG, "")
	layout2.Version = 2

	_, err = artifacts.DecodeKeyAttestation(layout2.Canonical())
	require.ErrorIs(t, err, artifacts.ErrUnsupported, "layout 2")
}

func TestAgreeOnKeyAttestations(t *testing.T) {
	t.Parallel()

	base := demoBaseCertificateHash()
	carried := demoKeyAttestation(t, demoOwnerID(), demoSeat(1), artifacts.KeyOriginCarried, base)
	restored := demoKeyAttestation(t, demoLimitsID(), demoSeat(2), artifacts.KeyOriginRestored, base)
	require.NotEqual(t, carried.OwnPublicShare, restored.OwnPublicShare)

	field, ok := artifacts.AgreeOnKeyAttestations([]*artifacts.KeyAttestation{carried, restored})
	require.True(t, ok, field)
	require.Empty(t, field)

	field, ok = artifacts.AgreeOnKeyAttestations(nil)
	require.True(t, ok)
	require.Empty(t, field)

	other := demoKeyAttestation(
		t,
		demoManagerID(),
		demoSeat(3),
		artifacts.KeyOriginCarried,
		demoAccountManifest().Hash(),
	)
	field, ok = artifacts.AgreeOnKeyAttestations([]*artifacts.KeyAttestation{carried, restored, other})
	require.False(t, ok)
	require.Equal(t, "base_certificate_hash", field)

	cases := map[string]func(*artifacts.KeyAttestation){
		"account_id":            func(a *artifacts.KeyAttestation) { a.AccountID = testUUID(t, 0x71) },
		"account_manifest_hash": func(a *artifacts.KeyAttestation) { a.AccountManifestHash = demoVault().Hash() },
		"key_epoch":             func(a *artifacts.KeyAttestation) { a.KeyEpoch = 1 },
		"attempt_id":            func(a *artifacts.KeyAttestation) { a.AttemptID = testUUID(t, 0x72) },
		"public_key":            func(a *artifacts.KeyAttestation) { a.PublicKey = ownShare(t, 7) },
		"address":               func(a *artifacts.KeyAttestation) { a.Address = "0x0" },
	}

	for want, mutate := range cases {
		changed := *restored
		mutate(&changed)

		field, ok = artifacts.AgreeOnKeyAttestations([]*artifacts.KeyAttestation{carried, &changed})
		require.False(t, ok, want)
		require.Equal(t, want, field)
	}

	for _, list := range [][]*artifacts.KeyAttestation{{nil, carried}, {carried, nil}} {
		field, ok = artifacts.AgreeOnKeyAttestations(list)
		require.False(t, ok)
		require.Equal(t, "nil attestation", field)
	}
}

// keyAttestationVectorFile mirrors testdata/vectors/key_attestation.json.
type keyAttestationVectorFile struct {
	Warning        string                     `json:"warning"`
	Note           string                     `json:"note"`
	KeyAttestation keyAttestationVectorRecord `json:"key_attestation"`
	Restored       keyAttestationVectorRecord `json:"restored_key_attestation"`
}

type keyAttestationVectorRecord struct {
	Domain              string `json:"domain"`
	SeedHex             string `json:"seed_hex"`
	IdentityPublicKey   string `json:"identity_public_key_hex"`
	Version             uint64 `json:"version"`
	AccountID           string `json:"account_id"`
	AccountManifestHash string `json:"account_manifest_hash"`
	KeyEpoch            uint64 `json:"key_epoch"`
	AttemptID           string `json:"attempt_id"`
	PublicKeyHex        string `json:"public_key_hex"`
	Address             string `json:"address"`
	SignerID            string `json:"signer_id"`
	Seat                string `json:"seat"`
	OwnPublicShareHex   string `json:"own_public_share_hex"`
	Origin              string `json:"origin"`
	BaseCertificateHash string `json:"base_certificate_hash"`
	CreatedAtUnixMs     int64  `json:"created_at_unix_ms"`
	CanonicalHex        string `json:"canonical_hex"`
	SignatureHex        string `json:"identity_signature_hex"`
}

func TestKeyAttestationVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/key_attestation.json")
	require.NoError(t, err)

	var file keyAttestationVectorFile

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(&file))

	got := reproduceKeyAttestationRecord(t, file.KeyAttestation)
	require.Equal(t, demoKeyAttestation(t, demoOwnerID(), demoSeat(1), artifacts.KeyOriginDKG, ""), got,
		"the vector records the owner's attestation this package's fixtures build")

	restored := reproduceKeyAttestationRecord(t, file.Restored)
	require.Equal(t, artifacts.KeyOriginRestored, restored.Origin)
	require.NotEmpty(t, restored.BaseCertificateHash, "a restored share names the certificate it continues")
	require.Positive(t, restored.KeyEpoch, "a restored share belongs to a later key epoch")
	require.Equal(t, got.OwnPublicShare, restored.OwnPublicShare, "restoring a share keeps its public part")
}

// reproduceKeyAttestationRecord rebuilds one vector record from its fields
// and requires the recorded bytes and signature, a decode of those bytes
// equal to the rebuilt value, and a signature that verifies.
func reproduceKeyAttestationRecord(t *testing.T, rec keyAttestationVectorRecord) *artifacts.KeyAttestation {
	t.Helper()

	require.Equal(t, "VKS_KEY_ATTESTATION_V1", rec.Domain)
	require.Equal(t, artifacts.KeyAttestationVersion, rec.Version)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, rec.SeedHex))
	require.Equal(t, rec.IdentityPublicKey, hex.EncodeToString(pub))

	got, err := artifacts.NewKeyAttestation(priv, artifacts.KeyAttestation{
		AccountID:           uuid.MustParse(rec.AccountID),
		AccountManifestHash: rec.AccountManifestHash,
		KeyEpoch:            rec.KeyEpoch,
		AttemptID:           uuid.MustParse(rec.AttemptID),
		PublicKey:           mustDecodeHex(t, rec.PublicKeyHex),
		Address:             rec.Address,
		SignerID:            uuid.MustParse(rec.SignerID),
		Seat:                rec.Seat,
		OwnPublicShare:      mustDecodeHex(t, rec.OwnPublicShareHex),
		Origin:              artifacts.KeyOrigin(rec.Origin),
		BaseCertificateHash: rec.BaseCertificateHash,
		CreatedAtUnixMs:     rec.CreatedAtUnixMs,
	})
	require.NoError(t, err)

	require.Equal(t, rec.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, rec.SignatureHex, hex.EncodeToString(got.IdentitySignature))
	require.NoError(t, got.Verify(pub, suiteProfile(t)))

	decoded, err := artifacts.DecodeKeyAttestation(mustDecodeHex(t, rec.CanonicalHex))
	require.NoError(t, err)

	decoded.IdentitySignature = got.IdentitySignature
	require.Equal(t, got, decoded)

	return got
}

func TestKeyAttestationVerifyRefusesNil(t *testing.T) {
	t.Parallel()

	var none *artifacts.KeyAttestation

	pub := publicOf(t, demoSignerPrivateKeys(t)[demoOwnerID()])
	require.ErrorIs(t, none.Verify(pub, suiteProfile(t)), artifacts.ErrInvalid)
}

// TestDecodeKeyAttestationRefusesOverlongFields: the own public share and
// the identity public key have one length each, and the decoder refuses a
// longer field before copying it.
func TestDecodeKeyAttestationRefusesOverlongFields(t *testing.T) {
	t.Parallel()

	a := demoKeyAttestation(t, demoOwnerID(), demoSeat(1), artifacts.KeyOriginDKG, "")

	for name, edit := range map[string]func(*artifacts.KeyAttestation){
		"own public share":    func(a *artifacts.KeyAttestation) { a.OwnPublicShare = make([]byte, 34) },
		"identity public key": func(a *artifacts.KeyAttestation) { a.IdentityPublicKey = make([]byte, 33) },
	} {
		long := *a
		edit(&long)

		got, err := artifacts.DecodeKeyAttestation(long.Canonical())
		require.ErrorIs(t, err, artifacts.ErrInvalid, name)
		require.ErrorContains(t, err, "at most", name)
		require.Nil(t, got, name)
	}

	// The lengths a well-formed attestation has still decode.
	_, err := artifacts.DecodeKeyAttestation(a.Canonical())
	require.NoError(t, err)
}
