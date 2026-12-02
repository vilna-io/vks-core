package artifacts_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"
)

func newDemoApproval(
	t *testing.T, decision artifacts.Decision,
) (*artifacts.TransactionApproval, identity.PublicKey) {
	t.Helper()

	pub, priv := testKeypair(t)

	intent := demoIntent()

	a, err := artifacts.NewTransactionApproval(
		priv, demoOwnerID(), intent.AccountID, intent.IntentID, intent.Hash(),
		intent.AccountManifestHash, intent.KeyEpoch, decision, demoCreatedAtUnixMs)
	require.NoError(t, err)

	return a, pub
}

func TestApprovalSignsVerifiesAndValidates(t *testing.T) {
	t.Parallel()

	a, pub := newDemoApproval(t, artifacts.DecisionAccepted)

	require.Equal(t, artifacts.ApprovalVersion, a.Version)
	require.NoError(t, a.Verify(pub))
	require.NoError(t, a.Validate())
}

// TestApprovalCannotBeReplayedAgainstAnotherIntent is the guarantee
// IntentHash exists for: a decision made on one transaction, pointed at
// another.
func TestApprovalCannotBeReplayedAgainstAnotherIntent(t *testing.T) {
	t.Parallel()

	a, pub := newDemoApproval(t, artifacts.DecisionAccepted)

	other := demoIntent()
	other.Payload = []byte("evm-transfer-payload-to-the-attacker")
	a.IntentHash = other.Hash()

	require.ErrorIs(t, a.Verify(pub), artifacts.ErrSignatureInvalid)
}

// TestApprovalRejectionCannotBecomeAnAcceptance: the second hostile value.
func TestApprovalRejectionCannotBecomeAnAcceptance(t *testing.T) {
	t.Parallel()

	a, pub := newDemoApproval(t, artifacts.DecisionRejected)
	require.NoError(t, a.Verify(pub))

	a.Decision = artifacts.DecisionAccepted
	require.ErrorIs(t, a.Verify(pub), artifacts.ErrSignatureInvalid)
}

func TestApprovalValidateRejects(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		mutate func(a *artifacts.TransactionApproval)
		want   error
	}{
		"foreign version": {
			mutate: func(a *artifacts.TransactionApproval) { a.Version = 2 },
			want:   artifacts.ErrUnsupported,
		},
		"nil signer id": {
			mutate: func(a *artifacts.TransactionApproval) { a.SignerID = uuid.Nil },
			want:   artifacts.ErrInvalid,
		},
		"nil account id": {
			mutate: func(a *artifacts.TransactionApproval) { a.AccountID = uuid.Nil },
			want:   artifacts.ErrInvalid,
		},
		"nil intent id": {
			mutate: func(a *artifacts.TransactionApproval) { a.IntentID = uuid.Nil },
			want:   artifacts.ErrInvalid,
		},
		"uppercase intent hash": {
			mutate: func(a *artifacts.TransactionApproval) {
				a.IntentHash = "sha256:" + "AB" + a.IntentHash[len("sha256:")+2:]
			},
			want: artifacts.ErrInvalid,
		},
		"empty intent hash": {
			mutate: func(a *artifacts.TransactionApproval) { a.IntentHash = "" },
			want:   artifacts.ErrInvalid,
		},
		"malformed manifest hash": {
			mutate: func(a *artifacts.TransactionApproval) { a.AccountManifestHash = "sha256:" },
			want:   artifacts.ErrInvalid,
		},
		"unknown decision": {
			mutate: func(a *artifacts.TransactionApproval) { a.Decision = "later" },
			want:   artifacts.ErrInvalid,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			a, _ := newDemoApproval(t, artifacts.DecisionAccepted)
			tc.mutate(a)

			require.ErrorIs(t, a.Validate(), tc.want)
		})
	}
}

func TestApprovalDecodeRoundTrips(t *testing.T) {
	t.Parallel()

	want, pub := newDemoApproval(t, artifacts.DecisionRejected)

	got, err := artifacts.DecodeTransactionApproval(want.Canonical())
	require.NoError(t, err)
	require.Nil(t, got.IdentitySignature)

	got.IdentitySignature = want.IdentitySignature
	require.Equal(t, want, got)
	require.NoError(t, got.Verify(pub))
}

func TestApprovalDecodeRejects(t *testing.T) {
	t.Parallel()

	a, _ := newDemoApproval(t, artifacts.DecisionAccepted)
	valid := a.Canonical()

	foreign := *a
	foreign.Version = 2

	_, err := artifacts.DecodeTransactionApproval(foreign.Canonical())
	require.ErrorIs(t, err, artifacts.ErrUnsupported)

	_, err = artifacts.DecodeTransactionApproval(valid[:len(valid)-3])
	require.ErrorIs(t, err, artifacts.ErrInvalid)

	_, err = artifacts.DecodeTransactionApproval(append(append([]byte(nil), valid...), 0x00))
	require.ErrorIs(t, err, artifacts.ErrInvalid)
}

// transactionApprovalVectorFile mirrors
// testdata/vectors/transaction_approval.json.
type transactionApprovalVectorFile struct {
	Warning      string              `json:"warning"`
	Note         string              `json:"note"`
	Domain       string              `json:"domain"`
	SeedHex      string              `json:"seed_hex"`
	PublicKeyHex string              `json:"identity_public_key_hex"`
	Approval     approvalVecApproval `json:"approval"`
	CanonicalHex string              `json:"canonical_hex"`
	SignatureHex string              `json:"identity_signature_hex"`
}

type approvalVecApproval struct {
	Version             uint64 `json:"version"`
	SignerID            string `json:"signer_id"`
	AccountID           string `json:"account_id"`
	IntentID            string `json:"intent_id"`
	IntentHash          string `json:"intent_hash"`
	AccountManifestHash string `json:"account_manifest_hash"`
	KeyEpoch            uint64 `json:"key_epoch"`
	Decision            string `json:"decision"`
	DecidedAtUnixMs     int64  `json:"decided_at_unix_ms"`
}

func TestTransactionApprovalVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/transaction_approval.json")
	require.NoError(t, err)

	var file transactionApprovalVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))
	require.Equal(t, "VKS_TX_APPROVAL_V1", file.Domain)

	pub, priv := keypairFromSeed(t, mustSeedByte(t, file.SeedHex))
	require.Equal(t, file.PublicKeyHex, hex.EncodeToString(pub))

	got, err := artifacts.NewTransactionApproval(
		priv,
		uuid.MustParse(file.Approval.SignerID),
		uuid.MustParse(file.Approval.AccountID),
		uuid.MustParse(file.Approval.IntentID),
		file.Approval.IntentHash,
		file.Approval.AccountManifestHash,
		file.Approval.KeyEpoch,
		artifacts.Decision(file.Approval.Decision),
		file.Approval.DecidedAtUnixMs,
	)
	require.NoError(t, err)

	require.Equal(t, artifacts.ApprovalVersion, file.Approval.Version)
	require.Equal(t, file.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, file.SignatureHex, hex.EncodeToString(got.IdentitySignature))
	require.NoError(t, got.Verify(pub))
	require.NoError(t, got.Validate())
	require.Equal(t, demoIntentHash(), file.Approval.IntentHash,
		"the vector decides on an intent no other fixture in this package describes")
}
