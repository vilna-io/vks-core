package tron_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// This fixture is produced exclusively from literal oracle inputs and SDK
// messages in actionOracles/ oracleRaw, never from a production builder.
func TestResourceVectorsRegenerateByteForByte(t *testing.T) {
	t.Parallel()
	type vector struct {
		Action  json.RawMessage `json:"action"`
		RawData string          `json:"raw_data_hex"`
		Digest  string          `json:"sha256"`
	}
	file := struct {
		Provenance string   `json:"provenance"`
		Vectors    []vector `json:"vectors"`
	}{
		Provenance: "Offline oracle: gotron-sdk v0.27.1 protocol protobufs; literal contract enum/type URLs and independently Base58Check-decoded addresses; transfer ABI selector a9059cbb, left-padded 20-byte recipient, big-endian uint256. Owner 417e5f4552091a69125d5dfcb7b8c2659029395bdf is secp256k1 generator (scalar 1). Reference 1234/0102030405060708; timestamp 1700000000000, expiration 1700000060000. Native live Nile vector remains separate. No RPC/network execution qualification.",
		Vectors:    make([]vector, 0),
	}
	for _, tc := range actionOracles(t) {
		_, raw, digest := oracleRaw(t, tc)
		file.Vectors = append(
			file.Vectors,
			vector{
				Action:  json.RawMessage(tc.action),
				RawData: hex.EncodeToString(raw),
				Digest:  hex.EncodeToString(digest[:]),
			},
		)
	}
	encoded, err := json.MarshalIndent(file, "", "  ")
	require.NoError(t, err)
	encoded = append(encoded, '\n')
	const path = "testdata/vectors/resource_actions.json"
	if *updateVectors {
		require.NoError(t, os.WriteFile(path, encoded, 0o600))
	}
	actual, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, string(encoded), string(actual))
}
