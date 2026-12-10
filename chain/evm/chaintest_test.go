package evm_test

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chaintest"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/evm"
)

// This file runs the published conformance kit (chaintest.Run) against the
// real family, twice: once for a self-paid transfer and once for a sponsor
// envelope, which are the family's two transaction-producing shapes and the
// two that reach Assemble's byte-exact comparison.
//
// Nothing here restates a golden value by hand. The transfer fixture's every
// value comes from the module's own vectors -- evm_address.json for the
// account, evm_signing_hash.json for the transaction. The envelope fixture
// takes its account from the same address vector and derives everything else
// in code from two deterministic scalars (the sponsor's 1, the sponsored
// account's 2): an envelope's ingredient is a signature by a SECOND party,
// and a literal for it in this file would be exactly the hand-restated
// value the rule forbids -- so it is signed here instead, by the same
// helpers envelope_test.go builds its own fixtures with.
//
// Both fixtures pin RawTx against an INDEPENDENT reconstruction -- go-ethereum
// building the transaction from the intent's own fields, never this package's
// buildDynamicFeeTx or buildEnvelopeTx -- so the kit's byte comparison asks
// whether Assemble produces the transaction go-ethereum produces, not whether
// Assemble equals itself.

// foreignActionKind is the kind chaintest's own honesty check
// (checkActions) stages against NewIntent to prove Actions() is the
// family's real admission table: it must be a kind this package's Action
// enum does NOT name (foreignKindParams belongs to this family per
// checkActions' own contract, so an action from another vocabulary
// entirely is what proves the boundary). chaintest's own default
// ("chaintest_foreign") would work identically; this is named explicitly
// so the kind the honesty check uses is self-documenting.
const foreignActionKind protocol.IntentKind = "evm_unsupported_action"

// TestEVMConformsToTheSeam is the one-call proof that the family satisfies
// every invariant the chain seam promises: identity, address derivation,
// intent construction with its params closed over TransferParams, network
// admission, the payload-vs-wrapper chain id agreement Prepare enforces
// (the EIP-1559 signing hash binds the chain id), plan shape, signature
// coverage and verification, the manager's
// view of what Prepare will actually sign, and the honesty of Actions()
// against what NewIntent actually admits.
func TestEVMConformsToTheSeam(t *testing.T) {
	t.Parallel()

	chaintest.Run(t, evm.Family{}, conformanceFixture(t))
}

// TestEVMConformsToTheSeamForASponsorEnvelope runs the same fourteen kit
// checks against the family's other transaction-producing shape: a
// sponsor_envelope carrying an ingredient signed by an account that is NOT
// the fixture's own.
//
// The path it covers is type 4. The ingredient carries an authorization
// tuple as well as an action signature, so buildEnvelopeTx builds a
// *types.SetCodeTx (EIP-7702) with a one-element AuthList and the delegate's
// own handleOps calldata -- which means the kit now drives Prepare, View and
// Assemble over a transaction type the transfer fixture never reaches, and
// the SetCodeTx arms of builtView and attachSignature are exercised through
// the seam's own entry points rather than only through this package's tests.
// The type-2 envelope (an ingredient with no tuple) stays covered by
// envelope_test.go's TestEnvelopeWithoutATupleIsTypeTwo; it produces a
// DynamicFeeTx, which is the shape the transfer fixture already drives here.
//
// The kit needs nothing new for this: chaintest.Fixture's single account is
// the sponsor, and the sponsored account's signatures are opaque bytes
// inside SponsorEnvelopeParams.Ingredient, which the kit never re-signs.
func TestEVMConformsToTheSeamForASponsorEnvelope(t *testing.T) {
	t.Parallel()

	chaintest.Run(t, evm.Family{}, envelopeConformanceFixture(t))
}

// addressCase is the subset of testdata/vectors/evm_address.json the
// conformance fixture reads.
type addressCase struct {
	Name              string `json:"name"`
	PrivateKeyDecimal string `json:"private_key_decimal"`
	PublicKeyHex      string `json:"public_key_hex"`
	Address           string `json:"address"`
}

// signingCase is the subset of testdata/vectors/evm_signing_hash.json the
// conformance fixture reads.
type signingCase struct {
	Name        string `json:"name"`
	PayloadHex  string `json:"payload_hex"`
	SigningHash string `json:"signing_hash"`
}

// conformanceFixture assembles the fixture from the vectors. The transfer
// params are the vector payload's own fields, decoded, minus the chain id --
// the chain id now comes from the chainGID argument, which is exactly the
// construction rule the kit's swapped-chain-id check leans on.
func conformanceFixture(t *testing.T) chaintest.Fixture {
	t.Helper()

	// The account: the address vector's first case, which is the generator
	// point (private key 1). The signature below is made with that same
	// private key, so the fixture guard here refuses to build anything if
	// the first case ever stops being the scalar-1 key -- a silent reorder
	// would otherwise hand every signature the wrong key and fail the kit
	// with a verification message instead of a fixture one.
	pub, addr := vectorAddressCase(t)

	// The transfer: the signing-hash vector's own values, decoded through
	// the package's own canonical encoding.
	decoded := vectorSigningIntent(t)

	chainGID := fmt.Sprintf("eip155:%d", decoded.ChainID)

	params := evm.TransferParams{
		To:      decoded.To,
		Value:   decoded.Value,
		Payment: decoded.Payment,
	}

	// The signature: made over the digest go-ethereum computes for the
	// vector's transaction -- the independent road, not Prepare's output --
	// so the kit's assembly check verifies the plan against a hash no code
	// in this package produced. The signing key is the account's own
	// (scalar 1, the generator point), asserted by vectorAddressCase.
	digest := goEthereumSigningHash(t, decoded)

	priv := demoPrivateKey(t)

	sig65, err := crypto.Sign(digest[:], priv)
	require.NoError(t, err,
		"test fixture: signing the vector transaction: %v", err)

	return chaintest.Fixture{
		Format:               protocol.AddressFormatEVM,
		PublicKey:            pub,
		Address:              addr,
		ChainGID:             chainGID,
		ForeignGID:           "bip122:000000000019d6689c085ae165831e93",
		Params:               params,
		ForeignParams:        chaintest.ForeignParams(),
		ForeignKind:          foreignActionKind,
		Signatures:           []chain.Signature{{Index: 0, Value: derFrom(t, sig65)}},
		RawTx:                goEthereumRawTx(t, decoded, sig65),
		PayloadBindsChainGID: true,
	}
}

// envelopeConformanceFixture assembles the sponsor_envelope fixture. The
// account is the transfer fixture's own -- the address vector's scalar-1
// case, the sponsor paying the gas -- and everything the envelope carries is
// built here from scalar 2, the sponsored account, through the same helpers
// envelope_test.go signs its fixtures with (wellFormedEnvelopeParts): an
// action signature over the HandleOps digest and a fresh installation
// authorization for Sepolia's own delegate row.
func envelopeConformanceFixture(t *testing.T) chaintest.Fixture {
	t.Helper()

	pub, sponsorAddr := vectorAddressCase(t)

	sponsorAcc, toAddr, ingredient := wellFormedEnvelopeParts(t)

	// Fail here if the fixture's sponsor differs from the address used to sign
	// its HandleOps digest, rather than hiding the mistake behind recovery failure.
	derived, err := evm.DeriveAddress(sponsorAcc)
	require.NoError(t, err,
		"test fixture: deriving the sponsor's address: %v", err)
	require.Equal(t, sponsorAddr, derived,
		"test fixture: the address vector's scalar-1 case and wellFormedEnvelopeParts' own sponsor "+
			"must be the same account")

	params := evm.SponsorEnvelopeParams{
		To:         toAddr,
		Ingredient: evm.EncodeIngredient(ingredient),
		Payment: evm.SelfPayment{
			Nonce:                0,
			GasLimit:             envelopeGasLimit,
			MaxFeePerGas:         envelopeMaxFeePerGas,
			MaxPriorityFeePerGas: envelopeMaxPriorityFeePerGas,
		},
	}

	// The signature: made over the digest go-ethereum computes for the
	// type-4 transaction this file reconstructs itself -- the independent
	// road, not Prepare's output -- with the sponsor's own scalar-1 key.
	unsigned := goEthereumEnvelopeTx(t, toAddr, ingredient)
	signer := types.LatestSignerForChainID(new(big.Int).SetUint64(appendixAChainID))
	digest := signer.Hash(types.NewTx(&unsigned))

	sig65, err := crypto.Sign(digest[:], demoPrivateKey(t))
	require.NoError(t, err,
		"test fixture: signing the envelope transaction: %v", err)

	return chaintest.Fixture{
		Format:               protocol.AddressFormatEVM,
		PublicKey:            pub,
		Address:              sponsorAddr,
		ChainGID:             fmt.Sprintf("eip155:%d", appendixAChainID),
		ForeignGID:           "bip122:000000000019d6689c085ae165831e93",
		Params:               params,
		ForeignParams:        chaintest.ForeignParams(),
		ForeignKind:          foreignActionKind,
		Signatures:           []chain.Signature{{Index: 0, Value: derFrom(t, sig65)}},
		RawTx:                goEthereumEnvelopeRawTx(t, unsigned, signer, sig65),
		PayloadBindsChainGID: true,
	}
}

// goEthereumEnvelopeTx builds go-ethereum's SetCodeTx for an envelope to
// toAddr carrying ingredient -- the independent counterpart of
// dynamicFeeTxFromIntent, for the type-4 shape. It reads the ingredient's own
// fields directly and never calls buildEnvelopeTx, so the digest hashed from
// it and the bytes marshalled from it owe nothing to the code under test.
// HandleOpsCalldata is this package's own production function, called here
// independently of prepare.go's own call site for the same reason
// actionFieldsFromIntent calls ERC20TransferCalldata: its byte-exact
// correctness is checked against the reference vector in handleops_test.go,
// and what this helper needs is that Prepare routes the same bytes into the
// transaction.
func goEthereumEnvelopeTx(t *testing.T, toAddr string, ingredient evm.Ingredient) types.SetCodeTx {
	t.Helper()

	require.NotNil(t, ingredient.Action,
		"test fixture: a sponsor_envelope's ingredient carries an action signature")
	require.NotNil(t, ingredient.Authorization,
		"test fixture: this fixture drives the type-4 path, which needs an authorization tuple")

	feeCap, ok := new(big.Int).SetString(envelopeMaxFeePerGas, 10)
	require.True(t, ok,
		"test fixture: invalid max_fee_per_gas %q", envelopeMaxFeePerGas)

	tipCap, ok := new(big.Int).SetString(envelopeMaxPriorityFeePerGas, 10)
	require.True(t, ok,
		"test fixture: invalid max_priority_fee_per_gas %q", envelopeMaxPriorityFeePerGas)

	auth := ingredient.Authorization

	return types.SetCodeTx{
		ChainID:    uint256.NewInt(appendixAChainID),
		Nonce:      0,
		GasTipCap:  uint256.MustFromBig(tipCap),
		GasFeeCap:  uint256.MustFromBig(feeCap),
		Gas:        envelopeGasLimit,
		To:         common.HexToAddress(toAddr),
		Value:      uint256.NewInt(0),
		Data:       evm.HandleOpsCalldata(ingredient.Action.UserOps, ingredient.Action.R, ingredient.Action.VS),
		AccessList: nil,
		AuthList: []types.SetCodeAuthorization{{
			ChainID: *uint256.NewInt(auth.ChainID),
			Address: common.HexToAddress(auth.Delegate),
			Nonce:   auth.Nonce,
			V:       auth.YParity,
			R:       *new(uint256.Int).SetBytes(auth.R[:]),
			S:       *new(uint256.Int).SetBytes(auth.S[:]),
		}},
		V: nil, R: nil, S: nil,
	}
}

// goEthereumEnvelopeRawTx marshals the signed type-4 transaction -- the
// envelope's counterpart of goEthereumRawTx, taking the unsigned transaction
// and signer its caller already built for the digest rather than rebuilding
// them, so the bytes and the digest cannot come from two different
// transactions.
func goEthereumEnvelopeRawTx(t *testing.T, unsigned types.SetCodeTx, signer types.Signer, sig65 []byte) []byte {
	t.Helper()

	signed, err := types.NewTx(&unsigned).WithSignature(signer, sig65)
	require.NoError(t, err,
		"test fixture: attaching the signature with go-ethereum: %v", err)

	raw, err := signed.MarshalBinary()
	require.NoError(t, err,
		"test fixture: marshalling the signed envelope: %v", err)

	return raw
}

// vectorAddressCase reads the address vector's first case and returns its
// public key and address. The private-key guard is the fixture's own
// honesty check: the signature the fixture carries is made with scalar 1,
// and only the generator-point case pairs that key with the account.
func vectorAddressCase(t *testing.T) ([]byte, string) {
	t.Helper()

	var file struct {
		Cases []addressCase `json:"cases"`
	}

	raw, err := os.ReadFile("testdata/vectors/evm_address.json")
	require.NoError(t, err,
		"reading evm_address.json: %v", err)

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing evm_address.json: %v", err)
	require.NotEmpty(t, file.Cases,
		"evm_address.json carries no cases")

	first := file.Cases[0]
	require.Equal(t, "1", first.PrivateKeyDecimal,
		"evm_address.json's first case must stay the generator point (private key 1): "+
			"the conformance fixture signs with that scalar")

	return mustDecodeHex(t, first.PublicKeyHex), first.Address
}

// vectorSigningIntent reads the signing-hash vector and returns its
// transaction, decoded from the recorded payload: the values enter this file
// only once, as the vector's own bytes.
func vectorSigningIntent(t *testing.T) evm.TxIntent {
	t.Helper()

	var file struct {
		Cases []signingCase `json:"cases"`
	}

	raw, err := os.ReadFile("testdata/vectors/evm_signing_hash.json")
	require.NoError(t, err,
		"reading evm_signing_hash.json: %v", err)

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing evm_signing_hash.json: %v", err)
	require.NotEmpty(t, file.Cases,
		"evm_signing_hash.json carries no cases")

	payload := mustDecodeHex(t, file.Cases[0].PayloadHex)

	intent, err := evm.DecodeIntent(payload)
	require.NoError(t, err,
		"test fixture: the vector payload does not decode: %v", err)

	return intent
}

// goEthereumRawTx marshals the signed EIP-1559 transaction go-ethereum builds
// from intent and the 65-byte R||S||V signature sig65 -- the independent road
// the fixture's RawTx is pinned against. WithSignature for a dynamic-fee
// transaction takes the recovery byte as the yParity the wire carries, which
// is exactly the form crypto.Sign returns.
func goEthereumRawTx(t *testing.T, intent evm.TxIntent, sig65 []byte) []byte {
	t.Helper()

	unsigned := dynamicFeeTxFromIntent(t, intent)
	signer := types.LatestSignerForChainID(new(big.Int).SetUint64(intent.ChainID))

	signed, err := types.NewTx(&unsigned).WithSignature(signer, sig65)
	require.NoError(t, err,
		"test fixture: attaching the signature with go-ethereum: %v", err)

	raw, err := signed.MarshalBinary()
	require.NoError(t, err,
		"test fixture: marshalling the signed transaction: %v", err)

	return raw
}

// dynamicFeeTxFromIntent builds go-ethereum's DynamicFeeTx from a TxIntent's
// own values -- every action the family builds a transaction for, the same
// dispatch prepare.go's own actionTransactionFields makes. It is the one
// translation every independent road in this package shares --
// prepare_test.go's goEthereumSigningHash hashes what this builds, and this
// file's goEthereumRawTx marshals it after attaching a signature.
func dynamicFeeTxFromIntent(t *testing.T, intent evm.TxIntent) types.DynamicFeeTx {
	t.Helper()

	require.NotNil(t, intent.Payment.Self,
		"test fixture: dynamicFeeTxFromIntent only knows a self payment")

	feeCap, ok := new(big.Int).SetString(intent.Payment.Self.MaxFeePerGas, 10)
	require.True(t, ok,
		"test fixture: invalid max_fee_per_gas %q", intent.Payment.Self.MaxFeePerGas)

	tipCap, ok := new(big.Int).SetString(intent.Payment.Self.MaxPriorityFeePerGas, 10)
	require.True(t, ok,
		"test fixture: invalid max_priority_fee_per_gas %q", intent.Payment.Self.MaxPriorityFeePerGas)

	to, value, data := actionFieldsFromIntent(t, intent)

	return types.DynamicFeeTx{
		ChainID:    new(big.Int).SetUint64(intent.ChainID),
		Nonce:      intent.Payment.Self.Nonce,
		GasTipCap:  tipCap,
		GasFeeCap:  feeCap,
		Gas:        intent.Payment.Self.GasLimit,
		To:         &to,
		Value:      value,
		Data:       data,
		AccessList: nil,
		V:          nil,
		R:          nil,
		S:          nil,
	}
}

// actionFieldsFromIntent is dynamicFeeTxFromIntent's per-action dispatch:
// the recipient/value pair for a plain transfer, or the token contract, a
// zero value and the ABI-encoded call for the two erc20 actions.
// evm.ERC20TransferCalldata/evm.ERC20ApproveCalldata are this package's own
// production code, not reimplemented here -- their own byte-exact
// correctness is params_test.go's job
// (TestERC20TransferParamsBuildTheTokenCall, checked against a hand-computed
// vector); what this helper needs is only that Prepare routes an
// erc20 action's fields into the same calldata, which is what calling the
// same function here, independently of prepare.go's own call site, proves.
func actionFieldsFromIntent(t *testing.T, intent evm.TxIntent) (common.Address, *big.Int, []byte) {
	t.Helper()

	switch intent.Action {
	case evm.ActionContractCall:
		value, ok := new(big.Int).SetString(intent.Value, 10)
		require.True(t, ok, "test fixture: invalid value %q", intent.Value)

		return common.HexToAddress(intent.To), value, intent.Data
	case evm.ActionTransfer:
		value, ok := new(big.Int).SetString(intent.Value, 10)
		require.True(t, ok, "test fixture: invalid value %q", intent.Value)

		return common.HexToAddress(intent.To), value, nil
	case evm.ActionERC20Transfer:
		amount, ok := new(big.Int).SetString(intent.Amount, 10)
		require.True(t, ok, "test fixture: invalid amount %q", intent.Amount)

		return common.HexToAddress(intent.Token), big.NewInt(0), evm.ERC20TransferCalldata(intent.To, amount)
	case evm.ActionERC20Approve:
		amount, ok := new(big.Int).SetString(intent.Amount, 10)
		require.True(t, ok, "test fixture: invalid amount %q", intent.Amount)

		return common.HexToAddress(intent.Token), big.NewInt(0), evm.ERC20ApproveCalldata(intent.Spender, amount)
	case evm.ActionDelegation, evm.ActionSponsorEnvelope, evm.ActionSponsorDelegation:
		// Unreachable: this helper serves dynamicFeeTxFromIntent, whose only
		// caller is the transfer fixture. The envelope fixture reaches
		// go-ethereum by its own road (goEthereumEnvelopeTx, which builds a
		// SetCodeTx from the ingredient rather than a DynamicFeeTx from an
		// intent), and neither fixture drives a delegation, which builds no
		// transaction at all. Named explicitly (falling through to the same
		// failure default gives) rather than left for default alone to
		// catch, so the exhaustive-switch check stays a live promise about
		// every Action this package names.
		fallthrough
	default:
		require.FailNowf(t, "test fixture", "dynamicFeeTxFromIntent does not know action %q", intent.Action)

		return common.Address{}, nil, nil
	}
}
