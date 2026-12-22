package main

import (
	"bytes"
	"encoding/hex"
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
)

// JSON keys only recovery_key.json carries.
const (
	keyRecoveryKeys   = "recovery_keys"
	keyRecoveryKeySet = "recovery_key_set"
	keyIssue          = "issue"
	keyHeldIssues     = "held_issues"
	keyEntries        = "entries"
)

// demoRecoveryPublicKeyBytes is the length of every demo recovery public
// key: opaque bytes whose only requirement is the length bound.
const demoRecoveryPublicKeyBytes = 65

const noteRecoveryKey = "Each demo signer's first recovery key in the vault of vault_manifest_v2.json, " +
	"and the recovery key set of that vault version: one entry per seat, ascending by seat. The " +
	"public keys are opaque test bytes. The artifacts test rebuilds every key from these fields and " +
	"verifies its exact bytes and signature, then rebuilds the set and verifies its bytes and hash."

// demoRecoveryPublicKey is the opaque recovery public key signer announces
// as issue: the last byte of the signer id followed by the issue number
// repeated, matching the artifacts tests' fixture.
func demoRecoveryPublicKey(signer uuid.UUID, issue uint64) []byte {
	return append([]byte{signer[15]}, bytes.Repeat([]byte{byte(issue)}, demoRecoveryPublicKeyBytes-1)...)
}

// demoRecoveryKeys returns every demo signer's issue-1 recovery key in the
// demo vault, in participant order, each with its identity public key.
func demoRecoveryKeys() ([]artifacts.AttributedRecoveryKey, error) {
	seeds := demoSeedsBySigner()
	vault := demoVaultV2()
	keys := make([]artifacts.AttributedRecoveryKey, 0, len(vault.Participants))

	for _, participant := range vault.Participants {
		pub, priv := seededIdentity(seeds[participant.SignerID])

		key, err := artifacts.NewRecoveryKey(priv, artifacts.RecoveryKey{
			Version:           artifacts.RecoveryKeyVersion,
			VaultID:           vault.VaultID,
			SignerID:          participant.SignerID,
			Issue:             1,
			PublicKey:         demoRecoveryPublicKey(participant.SignerID, 1),
			HeldIssues:        []uint64{1},
			CreatedAtUnixMs:   demoCreatedAtUnixMs,
			IdentitySignature: nil,
		})
		if err != nil {
			return nil, fmt.Errorf("demo recovery key of %s: %w", participant.SignerID, err)
		}

		keys = append(keys, artifacts.AttributedRecoveryKey{Key: key, IdentityPublicKey: pub})
	}

	return keys, nil
}

// buildRecoveryKeyVector produces recovery_key.json: the three demo signers'
// recovery keys and the recovery key set they form for the demo vault's
// first layout-2 version.
func buildRecoveryKeyVector() ([]byte, error) {
	keys, err := demoRecoveryKeys()
	if err != nil {
		return nil, err
	}

	set, err := artifacts.NewRecoveryKeySet(demoVaultV2(), keys)
	if err != nil {
		return nil, fmt.Errorf("demo recovery key set: %w", err)
	}

	seeds := demoSeedsBySigner()
	records := make([]map[string]any, 0, len(keys))

	for _, attributed := range keys {
		key := attributed.Key
		records = append(records, map[string]any{
			keyCanonicalHex:         hex.EncodeToString(key.Canonical()),
			keyCreatedAtUnixMs:      key.CreatedAtUnixMs,
			keyDomain:               string(canonical.DomainRecoveryKey),
			keyHeldIssues:           key.HeldIssues,
			keyIdentityPublicKeyHex: hex.EncodeToString(attributed.IdentityPublicKey),
			keyIdentitySignatureHex: hex.EncodeToString(key.IdentitySignature),
			keyIssue:                key.Issue,
			keyPublicKeyHex:         hex.EncodeToString(key.PublicKey),
			keySeedHex:              seededHex(seeds[key.SignerID]),
			keySignerID:             key.SignerID.String(),
			keyVaultID:              key.VaultID.String(),
			keyVersion:              key.Version,
		})
	}

	file := map[string]any{
		keyNote:           noteRecoveryKey,
		keyRecoveryKeySet: recoveryKeySetRecord(set),
		keyRecoveryKeys:   records,
		keyWarning:        warningTestSeed,
	}

	return marshalVector(file)
}

// recoveryKeySetRecord renders set for recovery_key.json.
func recoveryKeySetRecord(set *artifacts.RecoveryKeySet) map[string]any {
	entries := make([]map[string]any, 0, len(set.Entries))
	for _, entry := range set.Entries {
		entries = append(entries, map[string]any{
			keyIssue:        entry.Issue,
			keyPublicKeyHex: hex.EncodeToString(entry.PublicKey),
			keySeat:         entry.Seat,
			keySignerID:     entry.SignerID.String(),
		})
	}

	return map[string]any{
		keyCanonicalHex: hex.EncodeToString(set.Canonical()),
		keyDomain:       string(canonical.DomainRecoveryKeySet),
		keyEntries:      entries,
		keyHash:         set.Hash(),
		keyVaultHash:    set.VaultHash,
		keyVaultID:      set.VaultID.String(),
	}
}

// demoSeedsBySigner maps every demo signer's id to its identity key seed.
func demoSeedsBySigner() map[uuid.UUID]byte {
	return map[uuid.UUID]byte{
		mustParseUUID(demoOwnerIDString):   demoOwnerSeed,
		mustParseUUID(demoLimitsIDString):  demoLimitsSeed,
		mustParseUUID(demoManagerIDString): demoManagerSeed,
	}
}
