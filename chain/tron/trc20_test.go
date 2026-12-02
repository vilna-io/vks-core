package tron_test

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-core/chain/tron"
)

func TestTRC20Calldata(t *testing.T) {
	t.Parallel()
	const to = "TYNYPqVYqj7Fv8CqV3AJZ4mmhNuAx7CxHe"
	const prefix = "a9059cbb000000000000000000000000f5bc85c8b0f6554dda01a7c39ada4bb13887971f"
	for _, tc := range []struct{ amount, word string }{
		{"1", "0000000000000000000000000000000000000000000000000000000000000001"},
		{"115792089237316195423570985008687907853269984665640564039457584007913129639935", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
	} {
		t.Run(tc.amount, func(t *testing.T) {
			t.Parallel()
			data, err := tron.TransferCalldataForTest(to, tc.amount)
			require.NoError(t, err)
			require.Len(t, data, 68)
			require.Equal(t, prefix+tc.word, hex.EncodeToString(data))
		})
	}
	for _, amount := range []string{"", "0", "01", "+1", "-1", " 1", "1 ", "1.0", "1e3", "115792089237316195423570985008687907853269984665640564039457584007913129639936"} {
		_, err := tron.TransferCalldataForTest(to, amount)
		require.ErrorIs(t, err, chain.ErrIntentInvalid)
	}
	for _, address := range []string{"", "not-an-address", "TYNYPqVYqj7Fv8CqV3AJZ4mmhNuAx7CxHf", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"} {
		_, err := tron.TransferCalldataForTest(address, "1")
		require.ErrorIs(t, err, chain.ErrRecipientInvalid)
	}
}
