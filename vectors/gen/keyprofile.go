package main

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/vilna-io/vks-core/protocol"
)

// noteKeyprofile is keyprofile.json's note: the triples' external
// provenance, and why the rejection cases carry no vector file.
const noteKeyprofile = "One key/message/signature triple per key profile, each of which must " +
	"verify. Provenance is deliberately external to this module: the secp256k1 triple is the " +
	"first case of secp256k1.json -- public key of private key 1 (the generator point G), " +
	"digest = SHA-256 of 'vks-core secp256k1 vector', and the RFC 6979 deterministic low-S " +
	"signature that coincurve 21.0.0 and pure-Python ecdsa 0.19.2 produced independently and " +
	"agreed on byte for byte. The ed25519 triple is RFC 8032 section 7.1 TEST 2 verbatim: a " +
	"published vector, so a profile that agreed only with the Go standard library it calls " +
	"would still have to agree with the RFC here. Both triples are checked through " +
	"keyprofile.For(suite).Verify, and the same key is checked through ValidatePublicKey. The " +
	"rejection cases -- compressed keys, off-curve points, non-canonical y, high S -- carry no " +
	"vector file: they are constructed by arithmetic in keyprofile_test.go, where the " +
	"construction is the evidence."

// keyprofileVectorFile mirrors testdata/vectors/keyprofile.json: struct
// order, not sorted keys.
type keyprofileVectorFile struct {
	Note     string             `json:"note"`
	Profiles []keyprofileVector `json:"profiles"`
}

// keyprofileVector is one profile's key/message/signature triple.
type keyprofileVector struct {
	Name         string `json:"name"`
	Suite        string `json:"suite"`
	Curve        string `json:"curve"`
	PublicKeyHex string `json:"public_key_hex"`
	MessageHex   string `json:"message_hex"`
	SignatureHex string `json:"signature_hex"`
}

// The ed25519 triple of RFC 8032 section 7.1 TEST 2, verbatim: a published
// vector with provenance outside any implementation.
const (
	ed25519VectorPubHex = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
	ed25519VectorMsgHex = "72"
	ed25519VectorSigHex = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085" +
		"ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
)

// buildKeyprofileVector produces keyprofile.json. The secp256k1 triple is
// drawn from secp256k1.json's first case -- the same G public key, the same
// digest, the same DER signature -- so the two files cannot drift apart; the
// ed25519 triple is the RFC's own bytes, quoted as literals.
func buildKeyprofileVector() ([]byte, error) {
	digest := sha256.Sum256([]byte(secp256k1DigestPreimage))
	secpCase := secp256k1CaseInputs()[0]

	file := keyprofileVectorFile{
		Note: noteKeyprofile,
		Profiles: []keyprofileVector{
			{
				Name:         "secp256k1 via the ECDSA suite",
				Suite:        string(protocol.SuiteCBMPCEcdsaMPACv1),
				Curve:        string(protocol.CurveSecp256k1),
				PublicKeyHex: dkgPublicKeyHex,
				MessageHex:   hex.EncodeToString(digest[:]),
				SignatureHex: secpCase.derHex,
			},
			{
				Name:         "ed25519 via the EdDSA suite (RFC 8032 section 7.1 TEST 2)",
				Suite:        string(protocol.SuiteCBMPCEddsaMPACv1),
				Curve:        string(protocol.CurveEd25519),
				PublicKeyHex: ed25519VectorPubHex,
				MessageHex:   ed25519VectorMsgHex,
				SignatureHex: ed25519VectorSigHex,
			},
		},
	}

	// Nothing here is computed through keyprofile.For: the triples'
	// provenance is deliberately external (secp256k1.json's first case and
	// the RFC), and the reader test is what runs them through the profiles.

	return marshalVector(file)
}
