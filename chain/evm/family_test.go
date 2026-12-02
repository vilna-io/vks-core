package evm_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/evm"
)

// TestNetworksAdmitsAnyEIP155 pins the seam-level fact chain/README.md
// states for EVM: one key and one address serve every eip155 reference,
// mainnet or testnet alike, so Networks admits the whole namespace and
// refuses everything outside it.
func TestNetworksAdmitsAnyEIP155(t *testing.T) {
	t.Parallel()

	networks, ok := (evm.Family{}).Networks(protocol.AddressFormatEVM)
	require.True(t, ok, "Networks reported false for the one format EVM has")

	require.True(t, networks.Contains("eip155:1"),
		"eip155:1 (mainnet) must be admitted")
	require.True(t, networks.Contains("eip155:11155111"),
		"eip155:11155111 (Sepolia) must be admitted")
	require.False(t, networks.Contains("bip122:000000000019d6689c085ae165831e93"),
		"a Bitcoin chain id must not be admitted by an EVM network set")
}

// TestNetworksRejectsUnsupportedFormat is the companion negative case:
// Networks must not silently answer for a format that is not EVM's own.
func TestNetworksRejectsUnsupportedFormat(t *testing.T) {
	t.Parallel()

	_, ok := (evm.Family{}).Networks(protocol.AddressFormatP2WPKH)
	require.False(t, ok, "Networks answered for a non-EVM address format")
}

// TestDeadlineIsAbsent pins the fact that EVM imposes no network-side
// expiry: unlike Tron's expiration field or Solana's blockhash validity
// window, an EVM transaction is valid until its nonce is consumed or it is
// replaced, so the hub's own transaction TTL is the only window it gets.
func TestDeadlineIsAbsent(t *testing.T) {
	t.Parallel()

	_, ok := (evm.Family{}).Deadline(chain.Intent{}, 0)
	require.False(t, ok, "EVM must report no deadline")
}

// TestFamilyIDIsEVM is a minimal sanity check that the family answers its
// own identity correctly -- every other test in this package depends on the
// value matching protocol's row for the format this family serves.
func TestFamilyIDIsEVM(t *testing.T) {
	t.Parallel()

	require.Equal(t, protocol.FamilyEVM, (evm.Family{}).ID())
}
