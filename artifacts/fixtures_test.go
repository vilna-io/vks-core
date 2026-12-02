package artifacts_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
)

// The demo vault of the PoC: three signers under "owner AND 1-of(limits,
// manager)". Every id is fixed -- no generated UUID, no time.Now() -- so
// every fixture in this package is reproducible, and the signer ids are the
// ones testdata/vectors/accessrule.json already uses, so the two packages'
// fixtures describe one vault rather than two unrelated ones.
const (
	demoVaultIDString   = "019d0000-0000-7000-8000-0000000000f0"
	demoAccountIDString = "019d0000-0000-7000-8000-0000000000a1"
	demoOwnerIDString   = "019d0000-0000-7000-8000-000000000001"
	demoLimitsIDString  = "019d0000-0000-7000-8000-000000000002"
	demoManagerIDString = "019d0000-0000-7000-8000-000000000003"
)

// The demo window, as fixed Unix milliseconds: 2025-01-01 to 2025-02-01.
const (
	demoCreatedAtUnixMs int64 = 1_735_689_600_000
	demoExpiresAtUnixMs int64 = 1_738_368_000_000
)

// demoAttemptID and demoActivationAttemptID are the DKG attempt and the
// activation attempt of the demo certificate. They are deliberately
// different values: an activation test that reused the DKG attempt id is
// what check 11 refuses.
const (
	demoAttemptIDString           = "019d0000-0000-7000-8000-0000000000b1"
	demoActivationAttemptIDString = "019d0000-0000-7000-8000-0000000000b2"
)

// dkgPublicKeyHex is the SEC1 uncompressed secp256k1 public key for private
// key 1 -- the generator point G. A published constant with a known private
// key, so this package can produce real activation signatures that verify
// against it without inventing a key nobody can check.
const dkgPublicKeyHex = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
	"483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"

// demoAddress is the EIP-55 address dkgPublicKeyHex derives to -- the
// "generator point G" case of chain/evm/testdata/vectors/evm_address.json,
// whose value was independently re-derived outside this module and outside
// go-ethereum (see that file's own note). Copied verbatim, not retyped.
// Check 7 re-derives it through evmAddressStub (fake_family_test.go), not
// through the real chain/evm package -- see that file's doc comment for why.
const demoAddress = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"

// The three demo signers' identity key seeds. Deterministic, so a
// certificate fixture and the vector file describing it name the same keys;
// nothing secret is at stake, since these keys exist only inside the test
// binary.
const (
	demoOwnerSeed   byte = 0x11
	demoLimitsSeed  byte = 0x12
	demoManagerSeed byte = 0x13
)

// The demo participants' fixed fingerprints.
//
// The identity fingerprints are the fingerprints of the seeded keys above,
// written out rather than computed, so the vault manifest fixture is a
// constant and the vector file can record it. TestDemoFingerprintsMatchTheSeededKeys
// is what keeps the two from drifting -- a certificate's check 9 refuses an
// attestation whose presented key does not back the vault's declared
// fingerprint, so these have to be the real ones.
//
// The encryption fingerprints have no backing key at all and need none:
// nothing in this module verifies an encryption key, only records its
// fingerprint.
const (
	demoOwnerIdentityFP = identity.Fingerprint(
		"sha256:10ba682c8ad13513971e8b56881aab8bd702bb807796eca81932c735a94d6e6d")
	demoOwnerEncryptionFP = identity.Fingerprint(
		"sha256:4d1b31e2f6e96b71aa193134cb3e466abe99dead5ce37d2d1d286c02c47f642c")
	demoLimitsIdentityFP = identity.Fingerprint(
		"sha256:b0066359d64f97eb279947feeb083a96343d5f5a0a2c9cf82842f6f4749ff534")
	demoLimitsEncryptionFP = identity.Fingerprint(
		"sha256:4471270899061c4f4fadb3fb3d0e1b3c7fdf129d60a5fd83363d5218f1b2794e")
	demoManagerIdentityFP = identity.Fingerprint(
		"sha256:56fae12f7716462746a3a802817ca762f4e6217028b66e1a70a2a6a2e71b7fc7")
	demoManagerEncryptionFP = identity.Fingerprint(
		"sha256:ea9b1191e11d1c94b5b4d565354ebac95dc3dbea15e2e7400a4cc57a84cab651")
)

// sha256HexLen is the number of hex characters in a SHA-256 digest.
const sha256HexLen = 64

func demoVaultID() uuid.UUID   { return uuid.MustParse(demoVaultIDString) }
func demoAccountID() uuid.UUID { return uuid.MustParse(demoAccountIDString) }
func demoOwnerID() uuid.UUID   { return uuid.MustParse(demoOwnerIDString) }
func demoLimitsID() uuid.UUID  { return uuid.MustParse(demoLimitsIDString) }
func demoManagerID() uuid.UUID { return uuid.MustParse(demoManagerIDString) }

func demoAttemptID() uuid.UUID { return uuid.MustParse(demoAttemptIDString) }
func demoActivationAttemptID() uuid.UUID {
	return uuid.MustParse(demoActivationAttemptIDString)
}

// testUUID returns a fixed, deterministic UUID for fixtures that only need a
// value distinguishable from another test's, not a fresh random one.
func testUUID(t *testing.T, n byte) uuid.UUID {
	t.Helper()

	id := uuid.MustParse("019d0000-0000-7000-8000-000000000000")
	id[15] = n

	return id
}

func testKeypair(t *testing.T) (identity.PublicKey, identity.PrivateKey) {
	t.Helper()

	pub, priv, err := identity.Generate(rand.Reader)
	require.NoError(t, err,
		"generating identity key pair: %v", err)

	return pub, priv
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err,
		"test fixture: invalid hex %q: %v", s, err)

	return b
}

// freshAccountPub returns a new copy of the demo account's SEC1 public key
// on every call, so no two artifacts share one backing array and a test that
// mutates one key cannot silently mutate another's.
func freshAccountPub(t *testing.T) []byte {
	t.Helper()

	return mustDecodeHex(t, dkgPublicKeyHex)
}

// demoProtocolBlock is the cb-mpc ECDSA block every demo account manifest
// declares.
func demoProtocolBlock() artifacts.ProtocolBlock {
	return artifacts.ProtocolBlock{
		Suite:          protocol.SuiteCBMPCEcdsaMPACv1,
		Scheme:         protocol.SchemeECDSAMPC,
		Curve:          protocol.CurveSecp256k1,
		Backend:        "cb-mpc-go",
		BackendVersion: "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta",
	}
}

// demoVault builds the demo vault manifest: three participants, ascending by
// signer id, under "owner AND 1-of(limits, manager)".
func demoVault() artifacts.VaultManifest {
	return artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion,
		VaultID: demoVaultID(),
		Participants: []artifacts.Participant{
			{
				SignerID:                 demoOwnerID(),
				IdentityKeyFingerprint:   demoOwnerIdentityFP,
				EncryptionKeyFingerprint: demoOwnerEncryptionFP,
			},
			{
				SignerID:                 demoLimitsID(),
				IdentityKeyFingerprint:   demoLimitsIdentityFP,
				EncryptionKeyFingerprint: demoLimitsEncryptionFP,
			},
			{
				SignerID:                 demoManagerID(),
				IdentityKeyFingerprint:   demoManagerIdentityFP,
				EncryptionKeyFingerprint: demoManagerEncryptionFP,
			},
		},
		AccessRule: accessrule.Rule{
			Required:  []uuid.UUID{demoOwnerID()},
			Optional:  []uuid.UUID{demoLimitsID(), demoManagerID()},
			Threshold: 1,
		},
		CreatedAtUnixMs: demoCreatedAtUnixMs,
		ExpiresAtUnixMs: demoExpiresAtUnixMs,
	}
}

// demoAccountManifestFor builds the demo account manifest inside the vault
// identified by vaultHash: one EVM account, key epoch 0.
func demoAccountManifestFor(vaultHash string) artifacts.AccountManifest {
	return artifacts.AccountManifest{
		Version:         artifacts.AccountManifestVersion,
		AccountID:       demoAccountID(),
		VaultHash:       vaultHash,
		AddressFormat:   protocol.AddressFormatEVM,
		Protocol:        demoProtocolBlock(),
		KeyEpoch:        0,
		CreatedAtUnixMs: demoCreatedAtUnixMs,
		ExpiresAtUnixMs: demoExpiresAtUnixMs,
	}
}

// demoAccountManifest is demoAccountManifestFor bound to the demo vault.
func demoAccountManifest() artifacts.AccountManifest {
	return demoAccountManifestFor(demoVault().Hash())
}

// derFixture mirrors the ASN.1 SEQUENCE{r, s} DER encoding cb-mpc returns.
type derFixture struct {
	R *big.Int
	S *big.Int
}

// toDER re-encodes a dcrd ECDSA signature's (r, s) pair as DER, the wire form
// the certificate's activation check expects. It goes through encoding/asn1
// directly rather than the signature's own Serialize, so this package's
// fixtures are built the same way regardless of which signer produced them.
func toDER(t *testing.T, sig *dcrecdsa.Signature) []byte {
	t.Helper()

	r, s := sig.R(), sig.S()
	rBytes, sBytes := r.Bytes(), s.Bytes()

	der, err := asn1.Marshal(derFixture{
		R: new(big.Int).SetBytes(rBytes[:]),
		S: new(big.Int).SetBytes(sBytes[:]),
	})
	require.NoError(t, err,
		"toDER: asn1.Marshal: %v", err)

	return der
}

// accountPrivateKey returns the secp256k1 private key 1 -- the generator
// point G -- so a fixture can produce a real, verifiable activation self-test
// signature against dkgPublicKeyHex.
func accountPrivateKey(t *testing.T) *secp256k1.PrivateKey {
	t.Helper()

	raw := make([]byte, 32)
	raw[31] = 1

	return secp256k1.PrivKeyFromBytes(raw)
}

// signAccountDigest produces a DER-encoded ECDSA signature over digest under
// the demo account's private key, verifiable against dkgPublicKeyHex.
func signAccountDigest(t *testing.T, digest [32]byte) []byte {
	t.Helper()

	return toDER(t, dcrecdsa.Sign(accountPrivateKey(t), digest[:]))
}

// keypairFromSeed derives a deterministic identity key pair from a one-byte
// seed. Vector fixtures need reproducible keys; nothing secret is at stake,
// since these keys exist only inside the test binary.
func keypairFromSeed(t *testing.T, n byte) (identity.PublicKey, identity.PrivateKey) {
	t.Helper()

	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = n
	}

	priv := ed25519.NewKeyFromSeed(seed)

	pub, ok := priv.Public().(ed25519.PublicKey)
	require.True(t, ok,
		"ed25519.PrivateKey.Public() did not return an ed25519.PublicKey")

	return identity.PublicKey(pub), identity.PrivateKey(priv)
}

// demoSignerPrivateKeys returns the three demo signers' identity private
// keys, keyed by signer id: the keys whose fingerprints demoVault records.
func demoSignerPrivateKeys(t *testing.T) map[uuid.UUID]identity.PrivateKey {
	t.Helper()

	keys := make(map[uuid.UUID]identity.PrivateKey, 3)

	for id, seed := range map[uuid.UUID]byte{
		demoOwnerID():   demoOwnerSeed,
		demoLimitsID():  demoLimitsSeed,
		demoManagerID(): demoManagerSeed,
	} {
		_, priv := keypairFromSeed(t, seed)
		keys[id] = priv
	}

	return keys
}

// TestDemoFingerprintsMatchTheSeededKeys is what makes the written-out
// fingerprint constants trustworthy rather than merely plausible: a typo in
// one of them would make every certificate fixture fail check 9 with a
// message about a hostile hub, which is the wrong diagnosis and an expensive
// one to chase.
func TestDemoFingerprintsMatchTheSeededKeys(t *testing.T) {
	t.Parallel()

	cases := map[byte]identity.Fingerprint{
		demoOwnerSeed:   demoOwnerIdentityFP,
		demoLimitsSeed:  demoLimitsIdentityFP,
		demoManagerSeed: demoManagerIdentityFP,
	}

	for seed, want := range cases {
		pub, _ := keypairFromSeed(t, seed)
		require.Equal(t, want, pub.Fingerprint(),
			"the fingerprint constant for seed 0x%02x does not match its key", seed)
	}
}
