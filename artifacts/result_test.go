package artifacts_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/artifacts"
)

const demoSigningAttemptIDString = "019d0000-0000-7000-8000-0000000000d1"

func demoResult() artifacts.TransactionResult {
	intent := demoIntent()

	return artifacts.TransactionResult{
		Version:             artifacts.TransactionResultVersion,
		AccountID:           intent.AccountID,
		IntentID:            intent.IntentID,
		IntentHash:          intent.Hash(),
		AttemptID:           uuid.MustParse(demoSigningAttemptIDString),
		AccountManifestHash: intent.AccountManifestHash,
		KeyEpoch:            intent.KeyEpoch,
		RawTransaction:      []byte{0x02, 0xf8, 0x6c, 0x83, 0xaa, 0x36, 0xa7},
		TransactionHash:     "0x" + "ab" + "00000000000000000000000000000000000000000000000000000000000000"[:60],
	}
}

func TestResultValidateAcceptsTheDemoResult(t *testing.T) {
	t.Parallel()

	require.NoError(t, demoResult().Validate())
}

func TestResultValidateRejects(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		mutate func(r *artifacts.TransactionResult)
		want   error
	}{
		"foreign version": {
			mutate: func(r *artifacts.TransactionResult) { r.Version = 2 },
			want:   artifacts.ErrUnsupported,
		},
		"nil account id": {
			mutate: func(r *artifacts.TransactionResult) { r.AccountID = uuid.Nil },
			want:   artifacts.ErrInvalid,
		},
		"nil attempt id": {
			mutate: func(r *artifacts.TransactionResult) { r.AttemptID = uuid.Nil },
			want:   artifacts.ErrInvalid,
		},
		"malformed intent hash": {
			mutate: func(r *artifacts.TransactionResult) { r.IntentHash = "sha256:zz" },
			want:   artifacts.ErrInvalid,
		},
		"malformed manifest hash": {
			mutate: func(r *artifacts.TransactionResult) { r.AccountManifestHash = "" },
			want:   artifacts.ErrInvalid,
		},
		"empty raw transaction": {
			mutate: func(r *artifacts.TransactionResult) { r.RawTransaction = nil },
			want:   artifacts.ErrInvalid,
		},
		"empty transaction hash": {
			mutate: func(r *artifacts.TransactionResult) { r.TransactionHash = "" },
			want:   artifacts.ErrInvalid,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := demoResult()
			tc.mutate(&r)

			require.ErrorIs(t, r.Validate(), tc.want)
		})
	}
}

func TestResultHashCoversEveryField(t *testing.T) {
	t.Parallel()

	cases := map[string]func(r *artifacts.TransactionResult){
		"version":         func(r *artifacts.TransactionResult) { r.Version++ },
		"account id":      func(r *artifacts.TransactionResult) { r.AccountID = testUUID(t, 0xa9) },
		"intent id":       func(r *artifacts.TransactionResult) { r.IntentID = testUUID(t, 0xc9) },
		"intent hash":     func(r *artifacts.TransactionResult) { r.IntentHash = demoVault().Hash() },
		"attempt id":      func(r *artifacts.TransactionResult) { r.AttemptID = testUUID(t, 0xd9) },
		"manifest hash":   func(r *artifacts.TransactionResult) { r.AccountManifestHash = demoVault().Hash() },
		"key epoch":       func(r *artifacts.TransactionResult) { r.KeyEpoch++ },
		"raw transaction": func(r *artifacts.TransactionResult) { r.RawTransaction[0] ^= 0xff },
		"tx hash":         func(r *artifacts.TransactionResult) { r.TransactionHash += "0" },
	}

	baseline := demoResult().Hash()

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := demoResult()
			mutate(&r)

			require.NotEqual(t, baseline, r.Hash(),
				"mutating %s left the result hash unchanged", name)
		})
	}
}

func TestResultDecodeRoundTrips(t *testing.T) {
	t.Parallel()

	want := demoResult()

	got, err := artifacts.DecodeTransactionResult(want.Canonical())
	require.NoError(t, err)
	require.Equal(t, want, *got)
	require.Equal(t, want.Hash(), got.Hash())
}

func TestResultDecodeRejects(t *testing.T) {
	t.Parallel()

	valid := demoResult().Canonical()

	foreign := demoResult()
	foreign.Version = 2

	_, err := artifacts.DecodeTransactionResult(foreign.Canonical())
	require.ErrorIs(t, err, artifacts.ErrUnsupported)

	_, err = artifacts.DecodeTransactionResult(valid[:len(valid)-2])
	require.ErrorIs(t, err, artifacts.ErrInvalid)

	_, err = artifacts.DecodeTransactionResult(append(append([]byte(nil), valid...), 0x00))
	require.ErrorIs(t, err, artifacts.ErrInvalid)
}

// TestResultDecodePreservesTheExactSignedBytes: the raw transaction is the
// artifact, not a description of one, and a decode that normalised it would
// change what was broadcast.
func TestResultDecodePreservesTheExactSignedBytes(t *testing.T) {
	t.Parallel()

	buf := demoResult().Canonical()

	got, err := artifacts.DecodeTransactionResult(buf)
	require.NoError(t, err)

	before := hex.EncodeToString(got.RawTransaction)

	for i := range buf {
		buf[i] = 0
	}

	require.Equal(t, before, hex.EncodeToString(got.RawTransaction))
	require.Equal(t, demoResult().RawTransaction, got.RawTransaction)
}

// transactionResultVectorFile mirrors
// testdata/vectors/transaction_result.json.
type transactionResultVectorFile struct {
	Note         string        `json:"note"`
	Domain       string        `json:"domain"`
	Result       resultVecBody `json:"result"`
	CanonicalHex string        `json:"canonical_hex"`
	ResultHash   string        `json:"result_hash"`
}

type resultVecBody struct {
	Version             uint64 `json:"version"`
	AccountID           string `json:"account_id"`
	IntentID            string `json:"intent_id"`
	IntentHash          string `json:"intent_hash"`
	AttemptID           string `json:"attempt_id"`
	AccountManifestHash string `json:"account_manifest_hash"`
	KeyEpoch            uint64 `json:"key_epoch"`
	RawTransactionHex   string `json:"raw_transaction_hex"`
	TransactionHash     string `json:"transaction_hash"`
}

func TestTransactionResultVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/transaction_result.json")
	require.NoError(t, err)

	var file transactionResultVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))
	require.Equal(t, "VKS_TX_RESULT_V1", file.Domain)

	got := artifacts.TransactionResult{
		Version:             file.Result.Version,
		AccountID:           uuid.MustParse(file.Result.AccountID),
		IntentID:            uuid.MustParse(file.Result.IntentID),
		IntentHash:          file.Result.IntentHash,
		AttemptID:           uuid.MustParse(file.Result.AttemptID),
		AccountManifestHash: file.Result.AccountManifestHash,
		KeyEpoch:            file.Result.KeyEpoch,
		RawTransaction:      mustDecodeHex(t, file.Result.RawTransactionHex),
		TransactionHash:     file.Result.TransactionHash,
	}

	require.NoError(t, got.Validate())
	require.Equal(t, file.CanonicalHex, hex.EncodeToString(got.Canonical()))
	require.Equal(t, file.ResultHash, got.Hash())
	require.Equal(t, demoResult(), got,
		"the vector has drifted from the fixture every other test here uses")
}
