package tron_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
	"google.golang.org/protobuf/proto"

	"github.com/vilna-io/vks-core/chain/tron"
)

type rawDataVector struct {
	Note             string `json:"note"`
	RawDataHex       string `json:"raw_data_hex"`
	TxID             string `json:"txid"`
	RefBlockBytesHex string `json:"ref_block_bytes"`
	RefBlockHashHex  string `json:"ref_block_hash"`
	TimestampUnixMs  int64  `json:"timestamp"`
	ExpirationUnixMs int64  `json:"expiration"`
	OwnerAddressHex  string `json:"owner_address"`
	ToAddressHex     string `json:"to_address"`
	Amount           uint64 `json:"amount"`
}

// TestPrepareRefusesWrongSuite catches a curve-only account check: the
// Schnorr suite shares secp256k1 with Tron but cannot produce its ECDSA
// transaction signature.
func TestPrepareRefusesWrongSuite(t *testing.T) {
	t.Parallel()

	payload, err := tron.EncodeIntent(demoIntent())
	require.NoError(t, err)
	account := demoAccount(t)
	account.Suite = protocol.SuiteCBMPCSchnorrMPACv1

	_, err = tron.Prepare(account, wireIntent(payload))
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrSuiteMismatch)
}

// TestPrepareProducesSingleTransactionRequest pins the ceremony contract:
// one 32-byte digest at index zero, labelled for the whole transaction, with
// the account preserved for Assemble's key binding.
func TestPrepareProducesSingleTransactionRequest(t *testing.T) {
	t.Parallel()

	payload, err := tron.EncodeIntent(demoIntent())
	require.NoError(t, err)
	account := demoAccount(t)

	plan, err := tron.Prepare(account, wireIntent(payload))
	require.NoError(t, err)
	require.Len(t, plan.Requests, 1)
	require.Equal(t, 0, plan.Requests[0].Index)
	require.Equal(t, "transaction", plan.Requests[0].Label)
	require.Len(t, plan.Requests[0].Message, sha256.Size)
	require.Equal(t, account.Suite, plan.Account.Suite)
	require.True(t, bytes.Equal(account.PublicKey, plan.Account.PublicKey))
}

func decodeVectorHex(t *testing.T, field, value string) []byte {
	t.Helper()

	decoded, err := hex.DecodeString(value)
	require.NoError(t, err, "test fixture: decoding %s: %v", field, err)

	return decoded
}

// TestRawDataRebuildsByteForByte catches protobuf field drift, non-deterministic
// encoding and any raw_data field omitted by buildRaw. The expected bytes and
// digest came from a real Nile node, independently of this package.
func TestRawDataRebuildsByteForByte(t *testing.T) {
	t.Parallel()

	encodedVector, err := os.ReadFile("testdata/vectors/tron_raw_data.json")
	require.NoError(t, err, "reading raw_data vector: %v", err)

	var vector rawDataVector

	err = json.Unmarshal(encodedVector, &vector)
	require.NoError(t, err, "decoding raw_data vector: %v", err)

	owner := decodeVectorHex(t, "owner_address", vector.OwnerAddressHex)
	to := decodeVectorHex(t, "to_address", vector.ToAddressHex)
	wantRaw := decodeVectorHex(t, "raw_data_hex", vector.RawDataHex)

	raw, err := tron.BuildRawForTest(owner, to, tron.TxIntent{
		To:               "unused: buildRaw receives decoded recipient bytes",
		Amount:           vector.Amount,
		RefBlockBytes:    decodeVectorHex(t, "ref_block_bytes", vector.RefBlockBytesHex),
		RefBlockHash:     decodeVectorHex(t, "ref_block_hash", vector.RefBlockHashHex),
		TimestampUnixMs:  vector.TimestampUnixMs,
		ExpirationUnixMs: vector.ExpirationUnixMs,
	})
	require.NoError(t, err)

	gotRaw, err := (proto.MarshalOptions{
		NoUnkeyedLiterals: struct{}{},
		AllowPartial:      false,
		Deterministic:     true,
		UseCachedSize:     false,
	}).Marshal(raw)
	require.NoError(t, err)
	require.Equal(t, wantRaw, gotRaw, "rebuilt raw_data differs from the Nile node bytes")

	digest := sha256.Sum256(gotRaw)
	require.Equal(t, vector.TxID, hex.EncodeToString(digest[:]))
}
