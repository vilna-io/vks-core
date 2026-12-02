package bitcoin_test

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/bitcoin"
)

// mustDecodeHex decodes s or panics: it is only ever called on hex literals
// inside the test files themselves.
func mustDecodeHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}

	return b
}

// gPublicKeyHex is the generator point G, the same 65-byte uncompressed SEC1
// key chain/evm's address vectors use: one DKG key, addresses on every chain.
const gPublicKeyHex = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"

// gAccount is the account the address vectors are cut for: key G as an
// account in the format asked for, built the way every caller builds one --
// chain.NewAccount, which derives the suite from the format's own row in
// the protocol table and validates the key.
func gAccount(t *testing.T, format protocol.AddressFormat) chain.Account {
	t.Helper()

	acc, err := chain.NewAccount(format, mustDecodeHex(gPublicKeyHex))
	require.NoError(t, err, "building the G account for format %q", format)

	return acc
}

// setForBitcoin is the composition root's Set as these tests see it: the
// one family this package serves. It is built by assignment rather than a
// literal on purpose: the exhaustive linter's map mode -- which a real
// composition root WANTS holding it to every family the process serves --
// would otherwise demand the other three families' keys here, where the
// point is that this process serves exactly one.
func setForBitcoin() chain.Set {
	set := make(chain.Set)
	set[protocol.FamilyBitcoin] = bitcoin.Family{}

	return set
}
