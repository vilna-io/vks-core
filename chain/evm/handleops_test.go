package evm_test

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/chain/evm"
)

// Reference Sepolia transaction:
// 0x7b793f20ae4680930091cf5e4c89a8aac8a282af55d5759fd66e7065cafb516b,
// block 11671164. These values pin its EIP-712 hashes and compact signature.
const (
	// The same account authorizes the delegate and signs the HandleOps digest.
	appendixASender = appendixAAuthority

	// appendixADelegateNonce is the delegate nonce of this file's own
	// worked example: the vector mirror and the digest calls below read the
	// same value, so the three sites cannot drift apart.
	appendixADelegateNonce = 0

	appendixASponsor    = "0x8b353299baf186027B060E9666986EF3bB70cD65"
	appendixAUserOps    = "8b9efaa487baf75a37588fa9a1603c10af5508c200000000000000000000000000000000000000000000000000038d7ea4c680000000000000000000000000000000000000000000000000000000000000000000"
	appendixADomainHash = "b3698bb013c6ae300beec91f11dd52bdfa53f8a2cc6e07c2be009ec24b3ab01e"
	appendixAStructHash = "e4d8b81fb47075baca32753d348be29095061c5147e6d1512ac23878e22d31d9"
	appendixADigest     = "76d94ca992fcad5183515fa64289abe06e08ba6a0806f58450caf9a1d447d873"
	appendixAActionR    = "ad938c4359f8aad448f5afb2383b5124991b278321a1494fe8b5371004d44bd1"
	appendixAActionVS   = "cbdc0db5b9d6dadd92fd6770cb97ebe26d849b8aba1bce6a679f11af5ed91d16"
	appendixACalldata   = "74fa41210000000000000000000000000000000000000000000000000000000000000060ad938c4359f8aad448f5afb2383b5124991b278321a1494fe8b5371004d44bd1cbdc0db5b9d6dadd92fd6770cb97ebe26d849b8aba1bce6a679f11af5ed91d1600000000000000000000000000000000000000000000000000000000000000548b9efaa487baf75a37588fa9a1603c10af5508c200000000000000000000000000000000000000000000000000038d7ea4c680000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
)

// Recompute the hashes using independent typehash literals, so a production
// constant error cannot silently change both sides of the comparison.
func TestDomainAndStructHashesMatchTheVector(t *testing.T) {
	t.Parallel()

	userOps := mustDecodeHex(t, appendixAUserOps)

	domainTypehash := crypto.Keccak256([]byte("EIP712Domain(uint256 chainId,address verifyingContract)"))
	gotDomain := crypto.Keccak256(
		domainTypehash,
		common.LeftPadBytes(big.NewInt(appendixAChainID).Bytes(), 32),
		common.LeftPadBytes(common.HexToAddress(appendixASender).Bytes(), 32),
	)

	handleOpsTypehash := crypto.Keccak256([]byte("HandleOps(bytes32 data,uint256 nonce,address sponsor)"))
	gotStruct := crypto.Keccak256(
		handleOpsTypehash,
		crypto.Keccak256(userOps),
		common.LeftPadBytes(big.NewInt(0).Bytes(), 32), // delegate_nonce: 0, the account's first sponsored use
		common.LeftPadBytes(common.HexToAddress(appendixASponsor).Bytes(), 32),
	)

	require.Equal(t, appendixADomainHash, hex.EncodeToString(gotDomain),
		"domain hash\n got %x\nwant %s", gotDomain, appendixADomainHash)
	require.Equal(t, appendixAStructHash, hex.EncodeToString(gotStruct),
		"struct hash\n got %x\nwant %s", gotStruct, appendixAStructHash)
}

// TestDigestMatchesTheVector pins HandleOpsDigest itself against design
// appendix A's own stated digest -- the package's production function, not an
// independent recomputation (that is TestDomainAndStructHashesMatchTheVector's
// job).
func TestDigestMatchesTheVector(t *testing.T) {
	t.Parallel()

	userOps := mustDecodeHex(t, appendixAUserOps)

	got := evm.HandleOpsDigest(appendixAChainID, appendixASender, userOps, appendixADelegateNonce, appendixASponsor)
	want := mustDecode32(t, appendixADigest)

	require.Equal(t, want, got,
		"HandleOpsDigest\n got %x\nwant %s", got, appendixADigest)
}

// Recover the reference sender from compact (r, vs), whose parity bit is 1.
func TestDigestRecoversTheSender(t *testing.T) {
	t.Parallel()

	digest := mustDecode32(t, appendixADigest)
	sigR := mustDecodeHex(t, appendixAActionR)
	sigVS := mustDecodeHex(t, appendixAActionVS)

	parity := sigVS[0] >> 7
	require.Equal(t, byte(1), parity,
		"the reference signature must carry parity 1 in its top bit")

	sigS := append([]byte{sigVS[0] &^ 0x80}, sigVS[1:]...)
	sig := append(slices.Concat(sigR, sigS), parity)

	pub, err := crypto.SigToPub(digest[:], sig)
	require.NoError(t, err,
		"recovering the reference signature's public key: %v", err)

	require.Equal(t, appendixASender, crypto.PubkeyToAddress(*pub).Hex(),
		"the digest and signature must recover the reference sender")
}

// Reproduce the reference transaction's exact input bytes.
func TestCalldataMatchesTheTransaction(t *testing.T) {
	t.Parallel()

	userOps := mustDecodeHex(t, appendixAUserOps)
	sigR := mustDecode32(t, appendixAActionR)
	sigVS := mustDecode32(t, appendixAActionVS)

	got := evm.HandleOpsCalldata(userOps, sigR, sigVS)
	want := mustDecodeHex(t, appendixACalldata)

	require.Equal(t, want, got,
		"HandleOpsCalldata\n got %x\nwant %s", got, appendixACalldata)
	require.Len(t, got, 228,
		"the reference calldata is 228 bytes, got %d", len(got))
}

// Plain-transfer userOps contains the recipient, a padded value and empty calldata.
func TestPackUserOpBuildsThePlainTransferCase(t *testing.T) {
	t.Parallel()

	value, ok := new(big.Int).SetString("1000000000000000", 10) // 0.001 ETH
	require.True(t, ok)

	got := evm.PackUserOp(erc20RecipientAddress, value, nil)
	want := mustDecodeHex(t, appendixAUserOps)

	require.Equal(t, want, got,
		"PackUserOp\n got %x\nwant %s", got, appendixAUserOps)
	require.Len(t, got, 84,
		"a plain transfer's userOps is 84 bytes, got %d", len(got))
}

// Reuse the token-call fixture rather than maintaining another calldata copy.
func TestPackUserOpBuildsTheUSDCExample(t *testing.T) {
	t.Parallel()

	amount, ok := new(big.Int).SetString("10000000", 10) // 10 USDC, 6 decimals
	require.True(t, ok)

	data := evm.ERC20TransferCalldata(erc20RecipientAddress, amount)
	got := evm.PackUserOp(demoTokenAddress, big.NewInt(0), data)

	require.Len(t, got, 152,
		"the USDC reference userOps is 152 bytes, got %d", len(got))

	file := readHandleOpsVector(t)
	want := mustDecodeHex(t, file.USDCUserOpsHex)
	require.Equal(t, want, got,
		"PackUserOp (USDC example)\n got %x\nwant %s", got, file.USDCUserOpsHex)
}

// handleOpsVectorFile mirrors testdata/vectors/handleops.json's shape --
// this file's own reader-side type, kept separate from
// vectors_gen_test.go's generator-side type the same way
// evmAuthorizationVectorFile stays separate from authorizationVectorFile.
type handleOpsVectorFile struct {
	Note            string `json:"note"`
	ChainID         string `json:"chain_id"`
	Account         string `json:"account"`
	Sponsor         string `json:"sponsor"`
	DelegateNonce   string `json:"delegate_nonce"`
	UserOpsHex      string `json:"user_ops_hex"`
	DomainHash      string `json:"domain_hash"`
	StructHash      string `json:"struct_hash"`
	Digest          string `json:"digest"`
	R               string `json:"r"`
	VS              string `json:"vs"`
	RecoveredSender string `json:"recovered_sender"`
	CalldataHex     string `json:"calldata_hex"`
	USDCUserOpsHex  string `json:"usdc_user_ops_hex"`
}

func readHandleOpsVector(t *testing.T) handleOpsVectorFile {
	t.Helper()

	raw, err := os.ReadFile("testdata/vectors/handleops.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file handleOpsVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)

	return file
}

// TestVectorFileReproducesHandleOps reads testdata/vectors/handleops.json
// and checks that HandleOpsDigest and HandleOpsCalldata, run over its
// recorded inputs, reproduce its recorded outputs. Without this test the
// vector file is a comment nobody checks, not a check.
func TestVectorFileReproducesHandleOps(t *testing.T) {
	t.Parallel()

	file := readHandleOpsVector(t)
	userOps := mustDecodeHex(t, file.UserOpsHex)

	digest := evm.HandleOpsDigest(vectorUint64(file.ChainID), file.Account, userOps,
		vectorUint64(file.DelegateNonce), file.Sponsor)
	require.Equal(t, file.Digest, hex.EncodeToString(digest[:]),
		"HandleOpsDigest\n got %x\nwant %s", digest, file.Digest)

	calldata := evm.HandleOpsCalldata(userOps, mustDecode32(t, file.R), mustDecode32(t, file.VS))
	require.Equal(t, file.CalldataHex, hex.EncodeToString(calldata),
		"HandleOpsCalldata\n got %x\nwant %s", calldata, file.CalldataHex)
}

// TestNonzeroDelegateNonceChangesTheDigest closes the final adversarial
// review's finding 1 (handleops.go:87-91): every fixture in this file, and
// the appendix vector itself, signs delegate_nonce 0, so a regression that
// stopped binding delegateNonce into the struct hash would escape every
// other test here. This test recomputes the struct hash independently, the
// same way TestDomainAndStructHashesMatchTheVector does, at delegate_nonce
// 1 rather than 0, and checks it two ways: HandleOpsDigest's own output for
// that nonce must match the independent computation (so a regression that
// dropped delegateNonce from the struct hash disagrees with a computation
// that still names it), and it must differ from the appendix vector's own
// digest for otherwise identical inputs (so a regression that zeroed the
// nonce before hashing produces the same digest for two different
// ceremonies).
func TestNonzeroDelegateNonceChangesTheDigest(t *testing.T) {
	t.Parallel()

	userOps := mustDecodeHex(t, appendixAUserOps)
	const delegateNonce = 1

	handleOpsTypehash := crypto.Keccak256([]byte("HandleOps(bytes32 data,uint256 nonce,address sponsor)"))
	wantStruct := crypto.Keccak256(
		handleOpsTypehash,
		crypto.Keccak256(userOps),
		common.LeftPadBytes(big.NewInt(delegateNonce).Bytes(), 32),
		common.LeftPadBytes(common.HexToAddress(appendixASponsor).Bytes(), 32),
	)
	wantDigest := crypto.Keccak256([]byte{0x19, 0x01}, mustDecodeHex(t, appendixADomainHash), wantStruct)

	got := evm.HandleOpsDigest(appendixAChainID, appendixASender, userOps, delegateNonce, appendixASponsor)

	require.Equal(t, wantDigest, got[:],
		"HandleOpsDigest at delegate_nonce 1\n got %x\nwant %x", got, wantDigest)
	require.NotEqual(t, mustDecode32(t, appendixADigest), got,
		"HandleOpsDigest must differ from the zero-nonce vector when only delegate_nonce changes")
}
