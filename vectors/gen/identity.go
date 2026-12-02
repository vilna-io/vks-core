package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// identityVectorFile mirrors testdata/vectors/identity.json field for field,
// in the file's own order -- one of the three files whose key order is a
// struct's declaration order rather than a map's sorted one.
type identityVectorFile struct {
	Warning      string `json:"warning"`
	SeedHex      string `json:"seed_hex"`
	PublicKeyHex string `json:"public_key_hex"`
	Fingerprint  string `json:"fingerprint"`
	BodyHex      string `json:"body_hex"`
	Domain       string `json:"domain"`
	SignatureHex string `json:"signature_hex"`
}

// buildIdentityVector produces identity.json: the zero seed's key pair, the
// canonical body recorded alongside it, and the signature that key makes
// over that body under the vault-acceptance domain.
func buildIdentityVector() ([]byte, error) {
	// The zero seed is the vector's own recorded input, not new secret
	// material: identity.json has carried it since the file was written.
	seed := make([]byte, ed25519.SeedSize)

	pub, priv, err := identity.Generate(bytes.NewReader(seed))
	if err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}

	body := canonical.New().
		String("vks-core identity vector").
		Uint64(1).
		Finish()

	sig, err := identity.Sign(priv, canonical.DomainVaultAcceptance, body)
	if err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}

	file := identityVectorFile{
		Warning:      warningIdentitySeed,
		SeedHex:      hex.EncodeToString(seed),
		PublicKeyHex: hex.EncodeToString(pub),
		Fingerprint:  string(pub.Fingerprint()),
		BodyHex:      hex.EncodeToString(body),
		Domain:       string(canonical.DomainVaultAcceptance),
		SignatureHex: hex.EncodeToString(sig),
	}

	return marshalVector(file)
}
