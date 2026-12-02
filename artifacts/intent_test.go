package artifacts_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"
)

const demoIntentIDString = "019d0000-0000-7000-8000-0000000000c1"

// demoIntentHash is demoIntent().Hash(), spelled as a helper because Hash
// has a pointer receiver and a call on a function result is not addressable.
func demoIntentHash() string {
	intent := demoIntent()

	return intent.Hash()
}

func demoIntent() artifacts.TransactionIntent {
	return artifacts.TransactionIntent{
		Version:             artifacts.IntentVersion,
		IntentID:            uuid.MustParse(demoIntentIDString),
		AccountID:           demoAccountID(),
		AccountManifestHash: demoAccountManifest().Hash(),
		KeyEpoch:            0,
		ChainGID:            "eip155:11155111",
		Kind:                protocol.IntentKind("transfer"),
		Payload:             []byte("evm-transfer-payload"),
		CreatedAtUnixMs:     demoCreatedAtUnixMs,
		ExpiresAtUnixMs:     demoExpiresAtUnixMs,
	}
}

func TestIntentValidateAcceptsTheDemoIntent(t *testing.T) {
	t.Parallel()

	intent := demoIntent()
	require.NoError(t, intent.Validate())
}

func TestIntentValidateRejects(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		mutate func(i *artifacts.TransactionIntent)
		want   error
	}{
		"foreign version": {
			mutate: func(i *artifacts.TransactionIntent) { i.Version = 2 },
			want:   artifacts.ErrUnsupported,
		},
		"nil account id": {
			mutate: func(i *artifacts.TransactionIntent) { i.AccountID = uuid.Nil },
			want:   artifacts.ErrIntentInvalid,
		},
		"nil intent id": {
			mutate: func(i *artifacts.TransactionIntent) { i.IntentID = uuid.Nil },
			want:   artifacts.ErrIntentInvalid,
		},
		"malformed manifest hash": {
			mutate: func(i *artifacts.TransactionIntent) { i.AccountManifestHash = "sha256:nope" },
			want:   artifacts.ErrIntentInvalid,
		},
		"window does not open": {
			mutate: func(i *artifacts.TransactionIntent) { i.ExpiresAtUnixMs = i.CreatedAtUnixMs },
			want:   artifacts.ErrIntentInvalid,
		},
		"empty payload": {
			mutate: func(i *artifacts.TransactionIntent) { i.Payload = nil },
			want:   artifacts.ErrIntentInvalid,
		},
		"chain gid without a reference": {
			mutate: func(i *artifacts.TransactionIntent) { i.ChainGID = "eip155" },
			want:   artifacts.ErrIntentInvalid,
		},
		"chain gid with an empty reference": {
			mutate: func(i *artifacts.TransactionIntent) { i.ChainGID = "eip155:" },
			want:   artifacts.ErrIntentInvalid,
		},
		"chain gid in a namespace no family serves": {
			mutate: func(i *artifacts.TransactionIntent) { i.ChainGID = "foobar:1" },
			want:   artifacts.ErrIntentInvalid,
		},
		"chain gid with a hostile reference": {
			mutate: func(i *artifacts.TransactionIntent) { i.ChainGID = "eip155:11155111/../1" },
			want:   artifacts.ErrIntentInvalid,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			intent := demoIntent()
			tc.mutate(&intent)

			err := intent.Validate()
			require.Error(t, err)
			require.ErrorIs(t, err, tc.want)
		})
	}
}

// TestValidateRefusesEmptyKind: an empty Kind is the one shape Validate
// still refuses on its own -- everything else about which kinds exist is
// the family's business now (chain.Family.Actions), not this artifact's.
func TestValidateRefusesEmptyKind(t *testing.T) {
	t.Parallel()

	intent := demoIntent()
	intent.Kind = ""

	err := intent.Validate()
	require.Error(t, err)
	require.ErrorIs(t, err, artifacts.ErrIntentInvalid)
}

// TestValidateAcceptsAKindTheModuleNeverHeardOf: the closed set this
// package used to police is gone. "erc20_transfer" names no kind
// protocol.go ever declared -- there is no such declaration left -- and
// Validate has no business refusing it: NewIntent is where a family closes
// its own set, through Params.Kind and Actions, not here.
func TestValidateAcceptsAKindTheModuleNeverHeardOf(t *testing.T) {
	t.Parallel()

	intent := demoIntent()
	intent.Kind = "erc20_transfer"

	require.NoError(t, intent.Validate())
}

func TestIntentValidateAcceptsEveryDeclaredNamespace(t *testing.T) {
	t.Parallel()

	for _, chainGID := range []string{
		"eip155:11155111", "bip122:000000000019d6689c085ae165831e93",
		"tron:3448148188", "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
	} {
		intent := demoIntent()
		intent.ChainGID = chainGID
		require.NoError(t, intent.Validate(), "chain gid %q was refused", chainGID)
	}
}

func TestIntentHashCoversEveryField(t *testing.T) {
	t.Parallel()

	cases := map[string]func(i *artifacts.TransactionIntent){
		"version":       func(i *artifacts.TransactionIntent) { i.Version++ },
		"intent id":     func(i *artifacts.TransactionIntent) { i.IntentID = testUUID(t, 0xc9) },
		"account id":    func(i *artifacts.TransactionIntent) { i.AccountID = testUUID(t, 0xa9) },
		"manifest hash": func(i *artifacts.TransactionIntent) { i.AccountManifestHash = demoVault().Hash() },
		"key epoch":     func(i *artifacts.TransactionIntent) { i.KeyEpoch++ },
		"chain gid":     func(i *artifacts.TransactionIntent) { i.ChainGID = "eip155:1" },
		"kind":          func(i *artifacts.TransactionIntent) { i.Kind = protocol.IntentKind("nonce_init") },
		"payload":       func(i *artifacts.TransactionIntent) { i.Payload = append(i.Payload, 'x') },
		"created_at":    func(i *artifacts.TransactionIntent) { i.CreatedAtUnixMs++ },
		"expires_at":    func(i *artifacts.TransactionIntent) { i.ExpiresAtUnixMs++ },
	}

	base := demoIntent()
	baseline := base.Hash()

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			intent := demoIntent()
			mutate(&intent)

			require.NotEqual(t, baseline, intent.Hash(),
				"mutating %s left the intent hash unchanged", name)
		})
	}
}

// TestIntentChainIntentCarriesTheKindAndSharesThePayload: the bridge hands
// the family exactly what the artifact holds, with no family field to
// contradict the chain id.
func TestIntentChainIntentCarriesTheKindAndSharesThePayload(t *testing.T) {
	t.Parallel()

	intent := demoIntent()
	got := intent.ChainIntent()

	require.Equal(t, intent.ChainGID, got.ChainGID)
	require.Equal(t, intent.Kind, got.Kind)
	require.Equal(t, intent.Payload, got.Payload)

	family, ok := protocol.FamilyOfChainGID(got.ChainGID)
	require.True(t, ok)
	require.Equal(t, protocol.FamilyEVM, family)
}

func TestIntentDecodeRoundTrips(t *testing.T) {
	t.Parallel()

	want := demoIntent()

	got, err := artifacts.DecodeTransactionIntent(want.Canonical())
	require.NoError(t, err)
	require.Equal(t, want, *got)
	require.Equal(t, want.Hash(), got.Hash())
	require.NoError(t, got.Validate())
}

func TestIntentDecodeRejects(t *testing.T) {
	t.Parallel()

	base := demoIntent()
	valid := base.Canonical()

	foreign := demoIntent()
	foreign.Version = 2

	_, err := artifacts.DecodeTransactionIntent(foreign.Canonical())
	require.ErrorIs(t, err, artifacts.ErrUnsupported)

	_, err = artifacts.DecodeTransactionIntent(valid[:len(valid)-6])
	require.ErrorIs(t, err, artifacts.ErrInvalid)

	_, err = artifacts.DecodeTransactionIntent(append(append([]byte(nil), valid...), 0x00))
	require.ErrorIs(t, err, artifacts.ErrInvalid)
}

// TestIntentDecodeCopiesThePayload: a caller that reuses its read buffer must
// not be able to change a decoded intent under the reader's feet.
func TestIntentDecodeCopiesThePayload(t *testing.T) {
	t.Parallel()

	base := demoIntent()
	buf := base.Canonical()

	got, err := artifacts.DecodeTransactionIntent(buf)
	require.NoError(t, err)

	before := got.Hash()

	for i := range buf {
		buf[i] = 0
	}

	require.Equal(t, before, got.Hash())
	require.Equal(t, []byte("evm-transfer-payload"), got.Payload)
}

// txIntentVectorFile mirrors testdata/vectors/tx_intent.json.
type txIntentVectorFile struct {
	Note         string          `json:"note"`
	Domain       string          `json:"domain"`
	Intent       txIntentVecBody `json:"intent"`
	CanonicalHex string          `json:"canonical_hex"`
	IntentHash   string          `json:"intent_hash"`
}

type txIntentVecBody struct {
	Version             uint64 `json:"version"`
	IntentID            string `json:"intent_id"`
	AccountID           string `json:"account_id"`
	AccountManifestHash string `json:"account_manifest_hash"`
	KeyEpoch            uint64 `json:"key_epoch"`
	ChainGID            string `json:"chain_gid"`
	Kind                string `json:"kind"`
	PayloadHex          string `json:"payload_hex"`
	CreatedAtUnixMs     int64  `json:"created_at_unix_ms"`
	ExpiresAtUnixMs     int64  `json:"expires_at_unix_ms"`
}

func TestIntentVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/tx_intent.json")
	require.NoError(t, err)

	var file txIntentVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))
	require.Equal(t, "VKS_TX_INTENT_V1", file.Domain)

	got := artifacts.TransactionIntent{
		Version:             file.Intent.Version,
		IntentID:            uuid.MustParse(file.Intent.IntentID),
		AccountID:           uuid.MustParse(file.Intent.AccountID),
		AccountManifestHash: file.Intent.AccountManifestHash,
		KeyEpoch:            file.Intent.KeyEpoch,
		ChainGID:            file.Intent.ChainGID,
		Kind:                protocol.IntentKind(file.Intent.Kind),
		Payload:             mustDecodeHex(t, file.Intent.PayloadHex),
		CreatedAtUnixMs:     file.Intent.CreatedAtUnixMs,
		ExpiresAtUnixMs:     file.Intent.ExpiresAtUnixMs,
	}

	require.NoError(t, got.Validate())
	require.Equal(t, file.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, file.IntentHash, got.Hash())
	require.Equal(t, demoIntent(), got,
		"the vector has drifted from the fixture every other test here uses")
}
