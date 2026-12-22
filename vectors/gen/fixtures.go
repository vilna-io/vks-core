package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
)

// The demo access structure's fixed ids -- the same constants the owning
// packages' tests build their fixtures from (artifacts/fixtures_test.go is
// the source of these values; the vectors describe that one demo setup).
// Every id is fixed, so every producer here is reproducible.
const (
	demoVaultIDString   = "019d0000-0000-7000-8000-0000000000f0"
	demoAccountIDString = "019d0000-0000-7000-8000-0000000000a1"
	demoOwnerIDString   = "019d0000-0000-7000-8000-000000000001"
	demoLimitsIDString  = "019d0000-0000-7000-8000-000000000002"
	demoManagerIDString = "019d0000-0000-7000-8000-000000000003"
	demoHubIDString     = "019d0000-0000-7000-8000-00000000000e"
)

// The ids the one-off artifacts carry: the DKG and activation attempts of
// the demo certificate (deliberately distinct -- an activation test that
// reused the DKG attempt id is what certificate check 11 refuses), the demo
// transaction's intent and signing-attempt ids, and the envelope header's
// message and attempt ids.
const (
	demoAttemptIDString           = "019d0000-0000-7000-8000-0000000000b1"
	demoActivationAttemptIDString = "019d0000-0000-7000-8000-0000000000b2"

	demoIntentIDString         = "019d0000-0000-7000-8000-0000000000c1"
	demoSigningAttemptIDString = "019d0000-0000-7000-8000-0000000000d1"

	demoEnvelopeMessageIDString = "019d0000-0000-7000-8000-0000000000d1"
	demoEnvelopeAttemptIDString = "019d0000-0000-7000-8000-0000000000d2"

	demoAuditBaseIDString = "019d0000-0000-7000-8000-000000000000"
)

// The demo window, as fixed Unix milliseconds: 2025-01-01 to 2025-02-01.
// The envelope header's ten-minute expiry is its own constant because the
// window it bounds is one message's lifetime, not the demo month.
const (
	demoCreatedAtUnixMs         int64 = 1_735_689_600_000
	demoExpiresAtUnixMs         int64 = 1_738_368_000_000
	demoEnvelopeExpiresAtUnixMs int64 = 1_735_689_660_000
)

// The demo participants' deterministic identity seeds (one byte repeated 32
// times) and the envelope keys' seeds. Deterministic, so a vector and the
// fixture it describes name the same keys; nothing secret is at stake, since
// these keys exist only inside test binaries and this generator.
const (
	demoOwnerSeed   byte = 0x11
	demoLimitsSeed  byte = 0x12
	demoManagerSeed byte = 0x13
	demoHubSeed     byte = 0x31

	demoEnvelopeSenderSeedByte    byte = 0x02
	demoEnvelopeRecipientSeedByte byte = 0x03
)

// The demo participants' fixed fingerprints, written out rather than
// computed: the identity fingerprints are the fingerprints of the seeded
// keys above, and the encryption fingerprints have no backing key at all.
// Nothing here verifies an encryption key, only records its fingerprint.
const (
	demoOwnerIdentityFP = "sha256:10ba682c8ad13513971e8b56881aab8bd702bb807796eca81932c735a94d6e6d"
	demoOwnerEncFP      = "sha256:4d1b31e2f6e96b71aa193134cb3e466abe99dead5ce37d2d1d286c02c47f642c"
	demoLimitsIdentity  = "sha256:b0066359d64f97eb279947feeb083a96343d5f5a0a2c9cf82842f6f4749ff534"
	demoLimitsEncFP     = "sha256:4471270899061c4f4fadb3fb3d0e1b3c7fdf129d60a5fd83363d5218f1b2794e"
	demoManagerIdentity = "sha256:56fae12f7716462746a3a802817ca762f4e6217028b66e1a70a2a6a2e71b7fc7"
	demoManagerEncFP    = "sha256:ea9b1191e11d1c94b5b4d565354ebac95dc3dbea15e2e7400a4cc57a84cab651"
)

// dkgPublicKeyHex is the SEC1 uncompressed secp256k1 public key for private
// key 1 -- the generator point G. A published constant with a known private
// key, so the activation signatures in the demo certificate verify against
// it without inventing a key nobody can check.
const dkgPublicKeyHex = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
	"483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"

// demoAddress is the EIP-55 address dkgPublicKeyHex derives to, copied from
// the fixture the artifacts tests share.
const demoAddress = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"

// The demo account manifest's protocol block, as the tests' demoProtocolBlock
// builds it.
const (
	demoBackendName    = "cb-mpc-go"
	demoBackendVersion = "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta"
)

// The demo access structure's threshold: owner AND 1-of(limits, manager).
const demoThreshold = 1

// The activation tests' per-attempt id derivation and nonce layout: attempt
// ids walk the last byte up from 0xb2, and test i's nonce is
// i*nonceStride+j+1, so the two tests answer two different challenges.
const (
	activationAttemptLastByte = 0xb2
	nonceStride               = 100
	nonceFirstByte            = 1
	nonceSize                 = 32
)

// The audit chain's event ids walk the last byte of a fixed base id, and the
// demo envelope's session generation.
const (
	auditEventFirstByte   = 0x31
	demoSessionGeneration = 7
)

// auditPayloadHash is the stand-in EventPayloadHash the audit chain carries:
// audit events carry a hash of their payload, never the payload, so the
// value's only requirement is that it be a well-formed hash string.
const auditPayloadHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// The demo transaction's payload and the recorded raw transaction of its
// result. The payload is opaque to this module; the raw transaction is
// preserved byte for byte because it is the artifact, not a description.
const (
	demoIntentPayload = "evm-transfer-payload"
	demoRawTxHex      = "02f86c83aa36a7"
	demoTxHash        = "0xab000000000000000000000000000000000000000000000000000000000000"
)

// The demo envelope's plaintext and its recorded, non-reproducible Seal
// output (HPKE's ephemeral KEM key pair has no seedable hook -- see
// envelope.json's own note). The three sample values are literals on
// purpose; regenerating them is impossible by construction.
const (
	demoPlaintext = "share_2_of_3:round_1:ecdsa_mp_ac_dkg_message"

	sampleEncapsulationHex = "8f4b0f195314cfeebe75e963219c85cc30c07b98c56995bb4061a6e74306f320"
	sampleCiphertextHex    = "22d1fe40cdaef6361611a1e4d307966f44d5aec2c91a07970ba60d3aa428e122" +
		"cb2633bed097bf78da9f111c253341937d53022fc0f80128254ab9a0"
	sampleSenderSignatureHex = "14f911c8912a48d3a50c7a246d838043a5f0669947ccd62f95f91fd664a33c8f" +
		"c79ce1130ca26f6ca41cb3fee06aeffec34d92a4588eb7c2c1771bb00b1d4405"
)

// Prose fields the vector files carry -- the notes and warnings are part of
// the recorded bytes, so the generator owns them as literals.
const (
	warningTestSeed = "The seed below is a TEST key. It exists so this vector is reproducible; " +
		"it is not, and must never become, a key any deployment uses."

	noteVaultManifest = "The demo vault: three signers under \"owner AND 1-of(limits, manager)\". " +
		"The artifacts test rebuilds the manifest from these fields and verifies these exact " +
		"bytes and domain-separated hash."

	noteVaultManifestV2 = "The demo vault in layout 2: the signers, rule and window of vault_manifest.json, " +
		"each signer on a stored seat, as the created first version of the vault's lineage. " +
		"The artifacts test rebuilds the manifest from these fields and verifies these exact " +
		"bytes and domain-separated hash."

	noteAccountManifest = "The demo account: one EVM key inside the vault of vault_manifest.json."

	noteActivationChallenge = "The activation challenge of the demo account. The nonce is what makes " +
		"each challenge usable exactly once."

	// noteAttestation reproduces the committed file byte for byte, including
	// its one long-standing typo ("quorode" for "quorum"): the file's bytes
	// are the spec, and correcting prose here is a deliberate vector change,
	// not a generator cleanup.
	noteAttestation = "Two records: the owner's DKG attestation of the demo account, and the owner's " +
		"attestation of the activation self-test the quorode {owner, limits} performed over the " +
		"challenge in activation_challenge.json."

	noteKeyAttestation = "Two records of the owner's key attestation of the demo account: the account " +
		"key, the seat its share is bound to, the public part of that share (a compressed secp256k1 " +
		"point) and how the share was obtained. The first is a key from the key generation and names no " +
		"base certificate; the second is the same share restored at key epoch 1 and names the layout-2 " +
		"demo certificate it continues. The artifacts test rebuilds each attestation from its fields " +
		"and verifies these exact bytes and signatures."

	noteAuditEvent = "Three links of one signer's chain: initialisation (about neither a vault nor " +
		"an account), an invitation (about a vault), and a successful ceremony (about both). " +
		"Every event_payload_hash is a hash, never a payload."

	noteCertificate = "The demo account certificate: the vault of vault_manifest.json and the account " +
		"of account_manifest.json, both embedded in full, with one activation test per minimal " +
		"quorum. The nested manifests are recorded in their own vector files rather than restated here."

	noteCertificateV2 = "The demo account certificate in layout 2: the first version of the vault of " +
		"vault_manifest_v2.json and the account inside it, the vault's lineage of that one version with " +
		"every holder's acceptance, one key attestation per seat from the key generation, and one " +
		"activation test per minimal quorum. The account's first certificate names no previous one."

	noteCertificateAcceptance = "The owner's acceptance of the certificate in certificate.json. Its " +
		"certificate_hash is that certificate's own Hash(), which exists before any acceptance " +
		"does -- the two-round form."

	noteCertificateFile = "The container the certificate of certificate.json ships in: a version, " +
		"the certificate's canonical bytes, and the acceptances Canonical deliberately excludes."

	noteEnrollment = "The signed bundle a signer produces during pairing. Both keys are covered by " +
		"one signature, so whoever relays the exchange cannot swap either after the fact."

	noteHello = "Signed hello bodies bind peer identities, a nonce, and the session generation. " +
		"The signer's also binds its release and capabilities, the hub's its release and the " +
		"support status it tells the signer. Callers must check the expected nonce and enforce " +
		"session ordering. Version data is a compatibility mechanism, never a source of trust."

	noteEnvelope = "The canonical header is deterministic. sample_envelope uses randomized HPKE " +
		"encapsulation, so its ciphertext and sender signature are not reproducible constants. " +
		"The recorded sample is verified by opening it with the fixture keys and comparing the " +
		"plaintext; see envelope/envelope.go for the randomness contract."

	noteEnvelopeSample = "One real Seal() output over the header, keys and plaintext above -- not " +
		"reproducible, see the top-level note."

	noteApproval = "The owner's approval of the intent in tx_intent.json. IntentHash binds it to " +
		"those exact intent bytes, so it cannot be replayed against another transaction."

	noteResult = "The immutable output of one signing attempt over the intent in tx_intent.json. " +
		"The raw transaction is preserved byte for byte: it is the artifact, not a description of one."

	noteIntent = "A Sepolia transfer intent for the demo account. The payload is opaque to this " +
		"module and to the hub: only the chain family decodes it."

	noteVaultAcceptance = "The owner's acceptance of the vault in vault_manifest.json. The signature " +
		"stands over the canonical bytes below, so pointing this acceptance at another vault hash " +
		"breaks it."

	warningIdentitySeed = "seed_hex is deterministic (32 zero bytes) and exists only so this vector " +
		"is reproducible. Production code must never call identity.Generate with anything but " +
		"crypto/rand.Reader."
)

// mustParseUUID parses one of the fixed id literals above, failing loudly if
// a literal ever stops being a UUID.
func mustParseUUID(s string) uuid.UUID {
	id, err := uuid.Parse(s)
	if err != nil {
		panic(fmt.Errorf("vector fixture: parsing UUID %q: %w", s, err))
	}

	return id
}

// mustHex decodes one of the fixed hex literals above.
func mustHex(s string) []byte {
	raw, err := hex.DecodeString(s)
	if err != nil {
		panic(fmt.Errorf("vector fixture: decoding hex %q: %w", s, err))
	}

	return raw
}

// seededHex renders a one-byte repeated seed the way the vector files record
// one: lowercase hex of 32 identical bytes.
func seededHex(seed byte) string {
	return hex.EncodeToString(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

// seededIdentity derives the deterministic identity key pair a one-byte
// repeated seed produces -- the same shape the owning tests' keypairFromSeed
// uses, and the same shape identity.json records for its zero seed.
func seededIdentity(seed byte) (identity.PublicKey, identity.PrivateKey) {
	edPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))

	edPub, ok := edPriv.Public().(ed25519.PublicKey)
	if !ok {
		panic("vector fixture: ed25519.PrivateKey.Public did not return an ed25519.PublicKey")
	}

	return identity.PublicKey(edPub), identity.PrivateKey(edPriv)
}

// demoPrivateKeys derives the three demo signers' identity private keys,
// keyed by signer id: the keys whose fingerprints the vault manifest records.
func demoPrivateKeys() map[uuid.UUID]identity.PrivateKey {
	_, owner := seededIdentity(demoOwnerSeed)
	_, limits := seededIdentity(demoLimitsSeed)
	_, manager := seededIdentity(demoManagerSeed)

	return map[uuid.UUID]identity.PrivateKey{
		mustParseUUID(demoOwnerIDString):   owner,
		mustParseUUID(demoLimitsIDString):  limits,
		mustParseUUID(demoManagerIDString): manager,
	}
}

// demoVault builds the demo vault manifest: three participants, ascending by
// signer id, under owner AND 1-of(limits, manager).
func demoVault() artifacts.VaultManifest {
	return artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion1,
		VaultID:           mustParseUUID(demoVaultIDString),
		Sequence:          0,
		PreviousVaultHash: "",
		Change:            "",
		Participants: []artifacts.Participant{
			{
				SignerID:                 mustParseUUID(demoOwnerIDString),
				Seat:                     "",
				IdentityKeyFingerprint:   identity.Fingerprint(demoOwnerIdentityFP),
				EncryptionKeyFingerprint: identity.Fingerprint(demoOwnerEncFP),
			},
			{
				SignerID:                 mustParseUUID(demoLimitsIDString),
				Seat:                     "",
				IdentityKeyFingerprint:   identity.Fingerprint(demoLimitsIdentity),
				EncryptionKeyFingerprint: identity.Fingerprint(demoLimitsEncFP),
			},
			{
				SignerID:                 mustParseUUID(demoManagerIDString),
				Seat:                     "",
				IdentityKeyFingerprint:   identity.Fingerprint(demoManagerIdentity),
				EncryptionKeyFingerprint: identity.Fingerprint(demoManagerEncFP),
			},
		},
		AccessRule: accessrule.Rule{
			Required:  []uuid.UUID{mustParseUUID(demoOwnerIDString)},
			Optional:  []uuid.UUID{mustParseUUID(demoLimitsIDString), mustParseUUID(demoManagerIDString)},
			Threshold: demoThreshold,
		},
		CreatedAtUnixMs: demoCreatedAtUnixMs,
		ExpiresAtUnixMs: demoExpiresAtUnixMs,
	}
}

// demoSeatBaseString is the id every demo seat is derived from; its last
// byte is replaced by the seat number.
const demoSeatBaseString = "019d0000-0000-7000-8000-0000000c0000"

// demoSeat returns seat number n of the demo fixtures.
func demoSeat(n byte) string {
	id := mustParseUUID(demoSeatBaseString)
	id[15] = n

	return artifacts.NewSeat(id)
}

// demoVaultV2 is the demo vault in layout 2: the same three participants,
// rule and window as demoVault, with seats 1, 2 and 3 held by the owner, the
// limits signer and the manager, as the first version of its lineage.
func demoVaultV2() artifacts.VaultManifest {
	vault := demoVault()
	vault.Version = artifacts.VaultManifestVersion2
	vault.Change = artifacts.ChangeCreated

	for i := range vault.Participants {
		vault.Participants[i].Seat = demoSeat(byte(i + 1))
	}

	return vault
}

// demoProtocolBlock is the cb-mpc ECDSA block the demo account manifest
// declares.
func demoProtocolBlock() artifacts.ProtocolBlock {
	return artifacts.ProtocolBlock{
		Suite:          protocol.SuiteCBMPCEcdsaMPACv1,
		Scheme:         protocol.SchemeECDSAMPC,
		Curve:          protocol.CurveSecp256k1,
		Backend:        demoBackendName,
		BackendVersion: demoBackendVersion,
	}
}

// demoAccountManifest builds the demo account manifest inside the demo
// vault: one EVM account, key epoch 0.
func demoAccountManifest() artifacts.AccountManifest {
	return artifacts.AccountManifest{
		Version:         artifacts.AccountManifestVersion,
		AccountID:       mustParseUUID(demoAccountIDString),
		VaultHash:       demoVault().Hash(),
		AddressFormat:   protocol.AddressFormatEVM,
		Protocol:        demoProtocolBlock(),
		KeyEpoch:        0,
		CreatedAtUnixMs: demoCreatedAtUnixMs,
		ExpiresAtUnixMs: demoExpiresAtUnixMs,
	}
}

// demoIntent builds the demo transaction intent: a Sepolia transfer whose
// payload is opaque to this module.
func demoIntent() artifacts.TransactionIntent {
	return artifacts.TransactionIntent{
		Version:             artifacts.IntentVersion,
		IntentID:            mustParseUUID(demoIntentIDString),
		AccountID:           mustParseUUID(demoAccountIDString),
		AccountManifestHash: demoAccountManifest().Hash(),
		KeyEpoch:            0,
		ChainGID:            "eip155:11155111",
		Kind:                protocol.IntentKind("transfer"),
		Payload:             []byte(demoIntentPayload),
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
		ExpiresAtUnixMs:     demoExpiresAtUnixMs,
	}
}

// demoResult builds the recorded signing result of the demo intent.
func demoResult() artifacts.TransactionResult {
	intent := demoIntent()

	return artifacts.TransactionResult{
		Version:             artifacts.TransactionResultVersion,
		AccountID:           intent.AccountID,
		IntentID:            intent.IntentID,
		IntentHash:          intent.Hash(),
		AttemptID:           mustParseUUID(demoSigningAttemptIDString),
		AccountManifestHash: intent.AccountManifestHash,
		KeyEpoch:            intent.KeyEpoch,
		RawTransaction:      mustHex(demoRawTxHex),
		TransactionHash:     demoTxHash,
	}
}

// demoCertificate builds the complete, valid demo certificate: three DKG
// attestations, one activation test per minimal quorum, and three
// acceptances over the finished certificate's own hash. Everything in it is
// deterministic, so the same builder produces the fixture the vector files
// record. It is the generator's twin of the tests' demoCertificate.
func demoCertificate() (*artifacts.AccountCertificate, error) {
	vault := demoVault()
	account := demoAccountManifest()
	privs := demoPrivateKeys()

	cert := &artifacts.AccountCertificate{
		Version:                 artifacts.AccountCertificateVersion1,
		AccountID:               mustParseUUID(demoAccountIDString),
		VaultManifest:           vault,
		VaultHash:               vault.Hash(),
		AccountManifest:         account,
		AccountManifestHash:     account.Hash(),
		KeyEpoch:                account.KeyEpoch,
		DKGAttemptID:            mustParseUUID(demoAttemptIDString),
		PublicKey:               mustHex(dkgPublicKeyHex),
		Address:                 demoAddress,
		DKGAttestations:         nil,
		ActivationTests:         nil,
		Acceptances:             nil,
		CreatedAtUnixMs:         demoCreatedAtUnixMs,
		KeyAttestations:         nil,
		PreviousCertificateHash: "",
		Lineage:                 nil,
	}

	for _, participant := range vault.Participants {
		att, err := artifacts.NewDKGAttestation(privs[participant.SignerID], artifacts.DKGAttestation{
			Version:             artifacts.DKGAttestationVersion,
			AccountID:           cert.AccountID,
			AccountManifestHash: cert.AccountManifestHash,
			KeyEpoch:            cert.KeyEpoch,
			AttemptID:           cert.DKGAttemptID,
			PublicKey:           mustHex(dkgPublicKeyHex),
			Address:             cert.Address,
			SignerID:            participant.SignerID,
			IdentityPublicKey:   nil,
			CreatedAtUnixMs:     demoCreatedAtUnixMs,
			IdentitySignature:   nil,
		})
		if err != nil {
			return nil, fmt.Errorf("signing demo DKG attestation: %w", err)
		}

		cert.DKGAttestations = append(cert.DKGAttestations, att)
	}

	quorums, err := vault.AccessRule.MinimalQuorums()
	if err != nil {
		return nil, fmt.Errorf("demo access rule: %w", err)
	}

	for index, quorum := range quorums {
		err = appendActivationTest(cert, privs, index, quorum)
		if err != nil {
			return nil, err
		}
	}

	err = appendAcceptances(cert, privs)
	if err != nil {
		return nil, err
	}

	return cert, nil
}

// appendActivationTest builds one activation test: a fresh challenge, the
// quorum's real signature over its digest, and one attestation per member.
func appendActivationTest(
	cert *artifacts.AccountCertificate,
	privs map[uuid.UUID]identity.PrivateKey,
	index int,
	quorum []uuid.UUID,
) error {
	challenge := artifacts.ActivationChallenge{
		Version:             artifacts.ActivationChallengeVersion,
		AccountID:           cert.AccountID,
		AccountManifestHash: cert.AccountManifestHash,
		KeyEpoch:            cert.KeyEpoch,
		AttemptID:           activationAttemptFor(index),
		PublicKey:           mustHex(dkgPublicKeyHex),
		Nonce:               activationNonceFor(index),
	}

	test := &artifacts.ActivationTest{
		QuorumSignerIDs: quorum,
		ChallengeHash:   challenge.Hash(),
		Signature:       signAccountDigest(challenge.Digest()),
		Attestations:    nil,
	}

	for _, signerID := range quorum {
		att, err := artifacts.NewActivationAttestation(privs[signerID], artifacts.ActivationAttestation{
			Version:             artifacts.ActivationAttestationVersion,
			SignerID:            signerID,
			AccountID:           cert.AccountID,
			AccountManifestHash: cert.AccountManifestHash,
			KeyEpoch:            cert.KeyEpoch,
			AttemptID:           activationAttemptFor(index),
			ChallengeHash:       test.ChallengeHash,
			QuorumSignerIDs:     quorum,
			CreatedAtUnixMs:     demoCreatedAtUnixMs,
			IdentitySignature:   nil,
		})
		if err != nil {
			return fmt.Errorf("signing demo activation attestation: %w", err)
		}

		test.Attestations = append(test.Attestations, att)
	}

	cert.ActivationTests = append(cert.ActivationTests, test)

	return nil
}

// appendAcceptances signs one acceptance per vault participant over cert's
// own hash -- the two-round form: the hash exists before any acceptance does.
func appendAcceptances(cert *artifacts.AccountCertificate, privs map[uuid.UUID]identity.PrivateKey) error {
	certHash := cert.Hash()

	for _, participant := range cert.VaultManifest.Participants {
		acc, err := artifacts.NewCertificateAcceptance(privs[participant.SignerID], artifacts.CertificateAcceptance{
			Version:             artifacts.CertificateAcceptanceVersion,
			SignerID:            participant.SignerID,
			AccountID:           cert.AccountID,
			AccountManifestHash: cert.AccountManifestHash,
			KeyEpoch:            cert.KeyEpoch,
			CertificateHash:     certHash,
			CreatedAtUnixMs:     demoCreatedAtUnixMs,
			IdentitySignature:   nil,
		})
		if err != nil {
			return fmt.Errorf("signing demo certificate acceptance: %w", err)
		}

		cert.Acceptances = append(cert.Acceptances, acc)
	}

	return nil
}

// activationAttemptFor returns the activation attempt id of activation test
// i: distinct per test, and distinct from the certificate's DKG attempt id.
func activationAttemptFor(index int) uuid.UUID {
	id := mustParseUUID(demoActivationAttemptIDString)
	id[15] = activationAttemptLastByte + byte(index)

	return id
}

// activationNonceFor returns the fixed 32-byte nonce of activation test i,
// so the two tests of the demo certificate answer two different challenges.
func activationNonceFor(index int) []byte {
	nonce := make([]byte, nonceSize)

	for i := range nonce {
		nonce[i] = byte(index*nonceStride + i + nonceFirstByte)
	}

	return nonce
}

// derSignature mirrors the ASN.1 SEQUENCE{r, s} DER encoding cb-mpc returns.
type derSignature struct {
	R *big.Int
	S *big.Int
}

// demoOwnerShareScalar is the scalar behind the owner's demo public share.
const demoOwnerShareScalar = 2

// demoOwnerPublicShare is the owner's demo public share: 2·G in SEC1
// compressed form, a point whose discrete logarithm is known.
func demoOwnerPublicShare() []byte {
	return demoPublicShare(demoOwnerShareScalar)
}

// demoPublicShare is k·G in SEC1 compressed form for a small scalar k.
func demoPublicShare(k byte) []byte {
	raw := make([]byte, secp256k1.PrivKeyBytesLen)
	raw[len(raw)-1] = k

	return secp256k1.PrivKeyFromBytes(raw).PubKey().SerializeCompressed()
}

// demoOwnerKeyAttestation is the owner's attestation, on seat 1, of the demo
// account's key as it came out of the key generation.
func demoOwnerKeyAttestation() (*artifacts.KeyAttestation, error) {
	_, priv := seededIdentity(demoOwnerSeed)

	attestation, err := artifacts.NewKeyAttestation(priv, artifacts.KeyAttestation{
		Version:             artifacts.KeyAttestationVersion,
		AccountID:           mustParseUUID(demoAccountIDString),
		AccountManifestHash: demoAccountManifest().Hash(),
		KeyEpoch:            0,
		AttemptID:           mustParseUUID(demoAttemptIDString),
		PublicKey:           mustHex(dkgPublicKeyHex),
		Address:             demoAddress,
		SignerID:            mustParseUUID(demoOwnerIDString),
		Seat:                demoSeat(1),
		OwnPublicShare:      demoOwnerPublicShare(),
		Origin:              artifacts.KeyOriginDKG,
		BaseCertificateHash: "",
		IdentityPublicKey:   nil,
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
		IdentitySignature:   nil,
	})
	if err != nil {
		return nil, fmt.Errorf("demo key attestation: %w", err)
	}

	return attestation, nil
}

// demoOwnerRestoredKeyAttestation is the owner's attestation of the demo
// account's key at key epoch 1, its share of seat 1 restored for the key of
// the layout-2 demo certificate, which it names as its base.
func demoOwnerRestoredKeyAttestation() (*artifacts.KeyAttestation, error) {
	const restoredKeyEpoch = 1

	base, err := demoCertificateV2()
	if err != nil {
		return nil, err
	}

	account := base.AccountManifest
	account.KeyEpoch = restoredKeyEpoch

	_, priv := seededIdentity(demoOwnerSeed)

	attestation, err := artifacts.NewKeyAttestation(priv, artifacts.KeyAttestation{
		Version:             artifacts.KeyAttestationVersion,
		AccountID:           mustParseUUID(demoAccountIDString),
		AccountManifestHash: account.Hash(),
		KeyEpoch:            restoredKeyEpoch,
		AttemptID:           mustParseUUID(demoAttemptIDString),
		PublicKey:           mustHex(dkgPublicKeyHex),
		Address:             demoAddress,
		SignerID:            mustParseUUID(demoOwnerIDString),
		Seat:                demoSeat(1),
		OwnPublicShare:      demoOwnerPublicShare(),
		Origin:              artifacts.KeyOriginRestored,
		BaseCertificateHash: base.Hash(),
		IdentityPublicKey:   nil,
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
		IdentitySignature:   nil,
	})
	if err != nil {
		return nil, fmt.Errorf("demo restored key attestation: %w", err)
	}

	return attestation, nil
}

// accountPrivateKey returns the secp256k1 private key 1 -- the generator
// point G -- so the demo activation tests carry signatures that verify
// against dkgPublicKeyHex.
func accountPrivateKey() *secp256k1.PrivateKey {
	const lastByte = 1

	raw := make([]byte, secp256k1.PrivKeyBytesLen)
	raw[len(raw)-1] = lastByte

	return secp256k1.PrivKeyFromBytes(raw)
}

// signAccountDigest produces the DER-encoded ECDSA signature of digest under
// the demo account's private key, verifiable against dkgPublicKeyHex. It
// goes through encoding/asn1 directly rather than the signature's own
// Serialize, the same way the tests' fixtures do.
func signAccountDigest(digest [32]byte) []byte {
	sig := dcrecdsa.Sign(accountPrivateKey(), digest[:])

	r, s := sig.R(), sig.S()

	rBytes, sBytes := r.Bytes(), s.Bytes()

	der, err := asn1.Marshal(derSignature{
		R: new(big.Int).SetBytes(rBytes[:]),
		S: new(big.Int).SetBytes(sBytes[:]),
	})
	if err != nil {
		panic(fmt.Errorf("vector fixture: asn1.Marshal: %w", err))
	}

	return der
}

// demoCertificateV2 builds the demo account's layout-2 certificate over the
// first version of the layout-2 demo vault: the lineage of that one version
// with every holder's acceptance, one key attestation per holder from the key
// generation (own share (i+2)·G for participant i), one activation test per
// minimal quorum and one acceptance per holder. It is the generator's twin of
// the tests' demoCertificateV2.
func demoCertificateV2() (*artifacts.AccountCertificate, error) {
	vault := demoVaultV2()
	privs := demoPrivateKeys()

	entry, err := acceptedLineageEntry(vault, privs)
	if err != nil {
		return nil, err
	}

	account := demoAccountManifest()
	account.VaultHash = vault.Hash()

	cert := &artifacts.AccountCertificate{
		Version:                 artifacts.AccountCertificateVersion2,
		AccountID:               mustParseUUID(demoAccountIDString),
		VaultManifest:           vault,
		VaultHash:               vault.Hash(),
		AccountManifest:         account,
		AccountManifestHash:     account.Hash(),
		KeyEpoch:                account.KeyEpoch,
		DKGAttemptID:            mustParseUUID(demoAttemptIDString),
		PublicKey:               mustHex(dkgPublicKeyHex),
		Address:                 demoAddress,
		DKGAttestations:         nil,
		ActivationTests:         nil,
		Acceptances:             nil,
		CreatedAtUnixMs:         demoCreatedAtUnixMs,
		KeyAttestations:         nil,
		PreviousCertificateHash: "",
		Lineage:                 []artifacts.LineageEntry{entry},
	}

	err = appendKeyAttestations(cert, privs)
	if err != nil {
		return nil, err
	}

	quorums, err := vault.AccessRule.MinimalQuorums()
	if err != nil {
		return nil, fmt.Errorf("demo access rule: %w", err)
	}

	for index, quorum := range quorums {
		err = appendActivationTest(cert, privs, index, quorum)
		if err != nil {
			return nil, err
		}
	}

	err = appendAcceptances(cert, privs)
	if err != nil {
		return nil, err
	}

	return cert, nil
}

// acceptedLineageEntry is version with every participant's acceptance,
// decided 1 ms after the version opened.
func acceptedLineageEntry(
	version artifacts.VaultManifest, privs map[uuid.UUID]identity.PrivateKey,
) (artifacts.LineageEntry, error) {
	entry := artifacts.LineageEntry{Manifest: version, Acceptances: nil}

	for _, participant := range version.Participants {
		priv := privs[participant.SignerID]

		acceptance, err := artifacts.NewVaultAcceptance(
			priv, version.Hash(), participant.SignerID, artifacts.DecisionAccepted, version.CreatedAtUnixMs+1)
		if err != nil {
			return entry, fmt.Errorf("demo vault acceptance: %w", err)
		}

		pub, ok := ed25519.PrivateKey(priv).Public().(ed25519.PublicKey)
		if !ok {
			return entry, errNotEd25519
		}

		entry.Acceptances = append(entry.Acceptances, artifacts.SignedVaultDecision{
			Acceptance:        acceptance,
			IdentityPublicKey: identity.PublicKey(pub),
		})
	}

	return entry, nil
}

// errNotEd25519 means an identity key's public half is not Ed25519, a
// generator defect.
var errNotEd25519 = errors.New("vector fixture: identity key is not ed25519")

// appendKeyAttestations signs one key-generation attestation per holder of
// cert's vault version, on its seat.
func appendKeyAttestations(cert *artifacts.AccountCertificate, privs map[uuid.UUID]identity.PrivateKey) error {
	const firstShareScalar = 2

	for i, participant := range cert.VaultManifest.Participants {
		seat, _ := cert.VaultManifest.SeatOf(participant.SignerID)

		attestation, err := artifacts.NewKeyAttestation(privs[participant.SignerID], artifacts.KeyAttestation{
			Version:             artifacts.KeyAttestationVersion,
			AccountID:           cert.AccountID,
			AccountManifestHash: cert.AccountManifestHash,
			KeyEpoch:            cert.KeyEpoch,
			AttemptID:           cert.DKGAttemptID,
			PublicKey:           mustHex(dkgPublicKeyHex),
			Address:             cert.Address,
			SignerID:            participant.SignerID,
			Seat:                seat,
			OwnPublicShare:      demoPublicShare(byte(firstShareScalar + i)),
			Origin:              artifacts.KeyOriginDKG,
			BaseCertificateHash: "",
			IdentityPublicKey:   nil,
			CreatedAtUnixMs:     demoCreatedAtUnixMs,
			IdentitySignature:   nil,
		})
		if err != nil {
			return fmt.Errorf("signing demo key attestation: %w", err)
		}

		cert.KeyAttestations = append(cert.KeyAttestations, attestation)
	}

	return nil
}
