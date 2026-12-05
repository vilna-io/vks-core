package evm_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/chain/evm"
)

// Authorization vector from Sepolia transaction
// 0x7b793f20ae4680930091cf5e4c89a8aac8a282af55d5759fd66e7065cafb516b,
// block 11671164, installing the Dfns delegate. Keep the delegate in EIP-55
// spelling for exact-string comparisons, although signature hashing ignores case.
const (
	appendixAChainID   = 11155111
	appendixADelegate  = "0xa34E1E389097409aA65Ff374Af50B402E4A8F5C3"
	appendixANonce     = 1
	appendixAYParity   = 0
	appendixAR         = "f2eaa40112e5fd6509b9364e205b17406ddd3cb0137d204d72af7d3300a8c1ce"
	appendixAS         = "22f693087ec13396f580bcd6db6f918226273955276504e42e520c572fc2a00c"
	appendixASigHash   = "3ab0040e90fcedd8e80c5fcd963646160a2bc9f08521f21a8ba76026a1837a4c"
	appendixAAuthority = "0xDe81c6702dDC96b4fD8ff71E63f212AB52df2eBb"
)

// appendixATuple returns the reference transaction's authorization and signature.
func appendixATuple(t *testing.T) evm.AuthorizationTuple {
	t.Helper()

	return evm.AuthorizationTuple{
		ChainID:  appendixAChainID,
		Delegate: appendixADelegate,
		Nonce:    appendixANonce,
		YParity:  appendixAYParity,
		R:        mustDecode32(t, appendixAR),
		S:        mustDecode32(t, appendixAS),
	}
}

// mustDecode32 decodes s (64 hex characters, no "0x" prefix) into a
// [32]byte -- the fixed-size form AuthorizationTuple.R and .S carry.
func mustDecode32(t *testing.T, s string) [32]byte {
	t.Helper()

	b := mustDecodeHex(t, s)
	require.Len(t, b, 32,
		"test fixture: %q is not 32 bytes", s)

	return [32]byte(b)
}

// Pin the EIP-7702 signing hash to the reference authorization vector.
func TestSigHashMatchesTheVector(t *testing.T) {
	t.Parallel()

	got := appendixATuple(t).SigHash()
	want := mustDecode32(t, appendixASigHash)

	require.Equal(t, want, got,
		"SigHash\n got %x\nwant %s", got, appendixASigHash)
}

// TestAuthorityRecoversTheSender pins AuthorizationTuple.Authority against
// the same vector: the account that authorized the delegate is the
// transaction's own sender, recovered from (r, s, yParity=0) exactly as
// the design's own on-chain check found.
func TestAuthorityRecoversTheSender(t *testing.T) {
	t.Parallel()

	got, err := appendixATuple(t).Authority()
	require.NoError(t, err,
		"Authority: %v", err)
	require.Equal(t, appendixAAuthority, got)
}

// TestAuthorityDiffersForTheWrongYParity is this file's own distinct
// equivalence class from TestAuthorityRecoversTheSender: the same (r, s)
// under the other recovery candidate (yParity=1) recovers cleanly -- ECDSA
// recovery does not error on the wrong candidate, it recovers the wrong
// key -- to an address that is neither empty nor the vector's own sender.
// Without this test, a version of Authority that always returned yParity=0's
// answer regardless of t.YParity would still pass
// TestAuthorityRecoversTheSender.
func TestAuthorityDiffersForTheWrongYParity(t *testing.T) {
	t.Parallel()

	tuple := appendixATuple(t)
	tuple.YParity = 1

	got, err := tuple.Authority()
	require.NoError(t, err,
		"Authority: %v", err)
	require.NotEqual(t, appendixAAuthority, got,
		"Authority must not recover the vector's sender from the wrong parity candidate")
}

// Keep the allowlist expectation independent of the signing-hash fixture.
// Hashing ignores address casing; allowlist comparison requires canonical EIP-55.
const dfnsDelegateAddress = "0xa34E1E389097409aA65Ff374Af50B402E4A8F5C3"

// Every supported chain resolves to the same Dfns delegate. Unknown chains must
// return false, not an apparently usable zero-value entry.
func TestDelegateFor(t *testing.T) {
	t.Parallel()

	want := evm.DelegateEntry{
		Address:   dfnsDelegateAddress,
		NonceSlot: "0x10ee8db8a0021e326896fcf9b44ce61becefe5f52e3dfd0bb294aee9b73bc000",
	}

	tests := []struct {
		name    string
		chainID uint64
		ok      bool
	}{
		{name: "ethereum mainnet", chainID: 1, ok: true},
		{name: "bnb smart chain", chainID: 56, ok: true},
		{name: "bnb smart chain testnet", chainID: 97, ok: true},
		{name: "ethereum hoodi", chainID: 560048, ok: true},
		{name: "ethereum sepolia", chainID: 11155111, ok: true},
		{name: "unsupported polygon", chainID: 137, ok: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, ok := evm.DelegateFor(tc.chainID)
			require.Equal(t, tc.ok, ok)

			if tc.ok {
				require.Equal(t, want, got)
			} else {
				require.Zero(t, got)
			}
		})
	}
}

// evmAuthorizationVectorFile mirrors testdata/vectors/authorization.json's
// shape -- this file's own reader-side type, kept separate from
// vectors_gen_test.go's generator-side authorizationVectorFile the same
// way prepare_test.go's evmSigningHashVectorFile stays separate from
// vectors_gen_test.go's signingHashVectorFile.
type evmAuthorizationVectorFile struct {
	Note      string `json:"note"`
	ChainID   string `json:"chain_id"`
	Delegate  string `json:"delegate"`
	Nonce     string `json:"nonce"`
	YParity   uint8  `json:"y_parity"`
	R         string `json:"r"`
	S         string `json:"s"`
	SigHash   string `json:"sig_hash"`
	Authority string `json:"authority"`
}

// TestVectorFileReproducesTheAuthorizationTuple reads
// testdata/vectors/authorization.json and checks that building an
// AuthorizationTuple from its recorded fields reproduces its recorded
// sig_hash and authority. Without this test the vector file is a comment
// nobody checks, not a check.
func TestVectorFileReproducesTheAuthorizationTuple(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("testdata/vectors/authorization.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file evmAuthorizationVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)

	tuple := evm.AuthorizationTuple{
		ChainID:  vectorUint64(file.ChainID),
		Delegate: file.Delegate,
		Nonce:    vectorUint64(file.Nonce),
		YParity:  file.YParity,
		R:        mustDecode32(t, file.R),
		S:        mustDecode32(t, file.S),
	}

	gotSigHash := tuple.SigHash()
	wantSigHash := mustDecode32(t, file.SigHash)
	require.Equal(t, wantSigHash, gotSigHash,
		"SigHash\n got %x\nwant %s", gotSigHash, file.SigHash)

	gotAuthority, err := tuple.Authority()
	require.NoError(t, err,
		"Authority: %v", err)
	require.Equal(t, file.Authority, gotAuthority)
}
