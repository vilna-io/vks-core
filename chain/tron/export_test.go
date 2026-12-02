package tron

import "github.com/fbsobreira/gotron-sdk/pkg/proto/core"

// BuildRawForTest exposes buildRaw only to this package's external tests.
func BuildRawForTest(owner, to []byte, intent TxIntent) (*core.TransactionRaw, error) {
	return buildRaw(owner, to, intent)
}

// TransferCalldataForTest exposes only the bounded ABI helper to external tests.
func TransferCalldataForTest(to, amount string) ([]byte, error) { return transferCalldata(to, amount) }
