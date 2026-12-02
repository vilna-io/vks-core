package evm_test

import (
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/evm"
)

// Shared gas values from the reference envelope transaction.
const (
	envelopeGasLimit             = 134816
	envelopeMaxFeePerGas         = "2303209824"
	envelopeMaxPriorityFeePerGas = "50000000"
)

// EIP-7702 revokes delegation by authorizing the zero address.
const zeroDelegateAddress = "0x0000000000000000000000000000000000000000"

// A valid EIP-55 address outside the allowlist reaches the delegate comparison,
// rather than failing earlier address-format validation.
const unknownDelegateAddress = "0x000000000000000000000000000000000000dEaD"

// envelopeSponsoredPrivateKey and envelopeSponsoredAccount are the "to"
// account every envelope fixture in this file signs an action or an
// authorization tuple for: scalar 2, distinct from demoAccount's own scalar
// 1 (this file's sponsor throughout), so a self-sponsoring mistake in a
// fixture cannot silently make it the sponsor too.
func envelopeSponsoredPrivateKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	priv, err := crypto.ToECDSA(common.LeftPadBytes(big.NewInt(2).Bytes(), 32))
	require.NoError(t, err,
		"envelopeSponsoredPrivateKey: deriving from scalar 2: %v", err)

	return priv
}

func envelopeSponsoredAccount(t *testing.T) chain.Account {
	t.Helper()

	priv := envelopeSponsoredPrivateKey(t)
	acc, err := chain.NewAccount(protocol.AddressFormatEVM, crypto.FromECDSAPub(&priv.PublicKey))
	require.NoError(t, err)

	return acc
}

// signEnvelopeAction builds a well-formed ActionSignature: PackUserOp for a
// plain transfer of value wei to recipient with no calldata, HandleOpsDigest
// for chainID with sponsor as the paying account, signed by priv -- the
// same construction finishSponsoredAction (prepare.go) performs on the
// sponsored side, restated independently here with go-ethereum's own
// crypto.Sign so a defect in this package's own Assemble cannot silently
// agree with a fixture built the same wrong way.
func signEnvelopeAction(t *testing.T, priv *ecdsa.PrivateKey, chainID uint64, to, sponsor string,
	delegateNonce uint64, recipient string, value *big.Int) evm.ActionSignature {
	t.Helper()

	return signEnvelopeUserOps(t, priv, chainID, to, sponsor, delegateNonce, evm.PackUserOp(recipient, value, nil))
}

// signEnvelopeUserOps is signEnvelopeAction's own body over userOps exactly
// as given, whatever shape those bytes have: the signature is always
// well-formed and always recovers to priv's address, so a test built on it
// reaches every check after check 4 -- which is what a carried-call test
// needs, since the point is the bytes, never the signature over them.
func signEnvelopeUserOps(t *testing.T, priv *ecdsa.PrivateKey, chainID uint64, to, sponsor string,
	delegateNonce uint64, userOps []byte) evm.ActionSignature {
	t.Helper()

	digest := evm.HandleOpsDigest(chainID, to, userOps, delegateNonce, sponsor)

	sig, err := crypto.Sign(digest[:], priv)
	require.NoError(t, err,
		"signEnvelopeUserOps: signing the HandleOps digest: %v", err)

	var sigR, sigVS [32]byte

	copy(sigR[:], sig[:32])
	copy(sigVS[:], sig[32:64])
	sigVS[0] |= sig[64] << 7

	return evm.ActionSignature{UserOps: userOps, DelegateNonce: delegateNonce, R: sigR, VS: sigVS}
}

// signAuthorizationTuple builds a well-formed AuthorizationTuple signed by
// priv over its own SigHash -- the same construction buildAuthorizationTuple
// / buildSponsoredAuthorizationTuple (prepare.go) build before a real
// ceremony signs them, restated independently with go-ethereum's own
// crypto.Sign.
func signAuthorizationTuple(t *testing.T, priv *ecdsa.PrivateKey, chainID uint64, delegate string,
	nonce uint64) evm.AuthorizationTuple {
	t.Helper()

	tuple := evm.AuthorizationTuple{ChainID: chainID, Delegate: delegate, Nonce: nonce}
	hash := tuple.SigHash()

	sig, err := crypto.Sign(hash[:], priv)
	require.NoError(t, err,
		"signAuthorizationTuple: signing the tuple's own SigHash: %v", err)

	tuple.YParity = sig[64]
	copy(tuple.R[:], sig[:32])
	copy(tuple.S[:], sig[32:64])

	return tuple
}

// wellFormedEnvelopeParts returns the sponsor account every test in this
// file signs envelopes for (demoAccount, scalar 1), the sponsored account's
// own address (scalar 2) and a well-formed ingredient for it: an action
// signature for a plain 0.001 ETH transfer to erc20RecipientAddress plus a
// fresh installation authorization for Sepolia's own delegate table row --
// the happy-path fixture every refusal test in this file mutates exactly
// one thing away from.
func wellFormedEnvelopeParts(t *testing.T) (chain.Account, string, evm.Ingredient) {
	t.Helper()

	sponsorAcc := demoAccount(t)

	sponsorAddr, err := evm.DeriveAddress(sponsorAcc)
	require.NoError(t, err)

	toPriv := envelopeSponsoredPrivateKey(t)

	toAddr, err := evm.DeriveAddress(envelopeSponsoredAccount(t))
	require.NoError(t, err)

	action := signEnvelopeAction(t, toPriv, appendixAChainID, toAddr, sponsorAddr, 0,
		erc20RecipientAddress, big.NewInt(1000000000000000))
	tuple := signAuthorizationTuple(t, toPriv, appendixAChainID, sepoliaDelegateAddress, 1)

	return sponsorAcc, toAddr, evm.Ingredient{Action: &action, Authorization: &tuple}
}

// envelopeIntentFrom uses the reference transaction's gas fields.
func envelopeIntentFrom(action evm.Action, to string, ingredient evm.Ingredient) evm.TxIntent {
	return evm.TxIntent{
		ChainID: appendixAChainID,
		Action:  action,
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce: 0, GasLimit: envelopeGasLimit,
			MaxFeePerGas: envelopeMaxFeePerGas, MaxPriorityFeePerGas: envelopeMaxPriorityFeePerGas,
		}},
		To:         to,
		Ingredient: evm.EncodeIngredient(ingredient),
	}
}

// wireEnvelope wraps intent's own encoded payload in a chain.Intent, the
// same shape a real caller (the signer, driven by an already-validated
// artifacts.TransactionIntent) always builds.
func wireEnvelope(t *testing.T, intent evm.TxIntent) chain.Intent {
	t.Helper()

	payload, err := evm.EncodeIntent(intent)
	require.NoError(t, err)

	return chain.Intent{ChainGID: demoChainGID, Kind: intent.Action.Kind(), Payload: payload}
}

// decodeEnvelopeIngredient decodes intent's own ingredient bytes, so a test
// can mutate one field of an otherwise well-formed ingredient without
// reconstructing it from scratch.
func decodeEnvelopeIngredient(t *testing.T, intent evm.TxIntent) evm.Ingredient {
	t.Helper()

	ingredient, err := evm.DecodeIngredient(intent.Ingredient)
	require.NoError(t, err)

	return ingredient
}

// wellFormedEnvelopeIntent is this file's own happy path: a sponsor_envelope
// intent wireEnvelope can wrap directly, for the tests that need one
// end-to-end rather than piece by piece.
func wellFormedEnvelopeIntent(t *testing.T) (chain.Account, evm.TxIntent) {
	t.Helper()

	sponsorAcc, toAddr, ingredient := wellFormedEnvelopeParts(t)

	return sponsorAcc, envelopeIntentFrom(evm.ActionSponsorEnvelope, toAddr, ingredient)
}

// Independently reconstruct the reference type-4 transaction using go-ethereum.
// Its sponsor's private key is unavailable, so local signing fixtures use a
// separate test account rather than claiming end-to-end reproduction.
func TestEnvelopeSigningHashMatchesTheVector(t *testing.T) {
	t.Parallel()

	file := readEnvelopeCalldataVector(t)

	feeCap, ok := new(big.Int).SetString(file.MaxFeePerGas, 10)
	require.True(t, ok)

	tipCap, ok := new(big.Int).SetString(file.MaxPriorityFeePerGas, 10)
	require.True(t, ok)

	tx := types.SetCodeTx{
		ChainID:   uint256.MustFromDecimal(file.ChainID),
		Nonce:     vectorUint64(file.Nonce),
		GasTipCap: uint256.MustFromBig(tipCap),
		GasFeeCap: uint256.MustFromBig(feeCap),
		Gas:       vectorUint64(file.GasLimit),
		To:        common.HexToAddress(file.To),
		Value:     uint256.NewInt(0),
		Data:      mustDecodeHex(t, file.InputHex),
		AuthList: []types.SetCodeAuthorization{{
			ChainID: *uint256.MustFromDecimal(file.Authorization.ChainID),
			Address: common.HexToAddress(file.Authorization.Delegate),
			Nonce:   vectorUint64(file.Authorization.Nonce),
			V:       file.Authorization.YParity,
			R:       *uint256.MustFromBig(new(big.Int).SetBytes(mustDecodeHex(t, file.Authorization.R))),
			S:       *uint256.MustFromBig(new(big.Int).SetBytes(mustDecodeHex(t, file.Authorization.S))),
		}},
	}

	signer := types.LatestSignerForChainID(tx.ChainID.ToBig())
	got := signer.Hash(types.NewTx(&tx))
	want := mustDecodeHex(t, file.SigningHash)

	require.Equal(t, want, got[:],
		"type-4 signing hash\n got %x\nwant %s", got, file.SigningHash)
	require.Equal(t, file.InputHex, hex.EncodeToString(mustDecodeHex(t, appendixACalldata)),
		"the vector input must equal the reference transaction calldata")
}

// envelopeCalldataVectorFile mirrors testdata/vectors/envelope_calldata.json's
// shape -- this file's own reader-side type, kept separate from
// vectors_gen_test.go's generator-side type the same way every other vector
// file in this package splits the two.
type envelopeCalldataVectorFile struct {
	Note                 string                        `json:"note"`
	ChainID              string                        `json:"chain_id"`
	To                   string                        `json:"to"`
	Nonce                string                        `json:"nonce"`
	GasLimit             string                        `json:"gas_limit"`
	MaxFeePerGas         string                        `json:"max_fee_per_gas"`
	MaxPriorityFeePerGas string                        `json:"max_priority_fee_per_gas"`
	InputHex             string                        `json:"input_hex"`
	Authorization        envelopeCalldataAuthVectorRow `json:"authorization"`
	SigningHash          string                        `json:"signing_hash"`
}

type envelopeCalldataAuthVectorRow struct {
	ChainID  string `json:"chain_id"`
	Delegate string `json:"delegate"`
	Nonce    string `json:"nonce"`
	YParity  uint8  `json:"y_parity"`
	R        string `json:"r"`
	S        string `json:"s"`
}

func readEnvelopeCalldataVector(t *testing.T) envelopeCalldataVectorFile {
	t.Helper()

	raw, err := os.ReadFile("testdata/vectors/envelope_calldata.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file envelopeCalldataVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)

	return file
}

// TestPrepareEnvelopeSignsTheType4Transaction closes the plan's own
// end-to-end step for a real (synthetic) key pair: Prepare's own signing
// hash for a well-formed sponsor_envelope must equal the type-4 transaction
// this package's own field layout independently reproduces, the same
// cross-check TestSigningHashMatchesGoEthereum runs for a self-paid
// transaction.
func TestPrepareEnvelopeSignsTheType4Transaction(t *testing.T) {
	t.Parallel()

	sponsorAcc, intent := wellFormedEnvelopeIntent(t)
	ingredient := decodeEnvelopeIngredient(t, intent)

	plan, err := evm.Prepare(sponsorAcc, wireEnvelope(t, intent))
	require.NoError(t, err)
	require.Len(t, plan.Requests, 1,
		"an envelope signs exactly one request, the transaction itself")
	require.Equal(t, "transaction", plan.Requests[0].Label)

	calldata := evm.HandleOpsCalldata(ingredient.Action.UserOps, ingredient.Action.R, ingredient.Action.VS)

	feeCap, _ := new(big.Int).SetString(envelopeMaxFeePerGas, 10)
	tipCap, _ := new(big.Int).SetString(envelopeMaxPriorityFeePerGas, 10)

	tx := types.SetCodeTx{
		ChainID:   uint256.NewInt(appendixAChainID),
		Nonce:     0,
		GasTipCap: uint256.MustFromBig(tipCap),
		GasFeeCap: uint256.MustFromBig(feeCap),
		Gas:       envelopeGasLimit,
		To:        common.HexToAddress(intent.To),
		Value:     uint256.NewInt(0),
		Data:      calldata,
		AuthList: []types.SetCodeAuthorization{{
			ChainID: *uint256.NewInt(ingredient.Authorization.ChainID),
			Address: common.HexToAddress(ingredient.Authorization.Delegate),
			Nonce:   ingredient.Authorization.Nonce,
			V:       ingredient.Authorization.YParity,
			R:       *new(uint256.Int).SetBytes(ingredient.Authorization.R[:]),
			S:       *new(uint256.Int).SetBytes(ingredient.Authorization.S[:]),
		}},
	}

	signer := types.LatestSignerForChainID(big.NewInt(appendixAChainID))
	want := signer.Hash(types.NewTx(&tx))

	require.Equal(t, want[:], plan.Requests[0].Message,
		"Prepare's own type-4 signing hash\n got %x\nwant %x", plan.Requests[0].Message, want)
}

// TestEnvelopeRefusesHighS is the plan's own named step: an action
// signature whose vs carries a high-S value in its own low 255 bits must be
// refused end to end -- DecodeIngredient's own decode-time check
// (isLowSFromVS) already guarantees this unconditionally for every
// ingredient finishEnvelope ever builds from, so this proves the refusal
// survives the full Prepare path, not merely DecodeIngredient in isolation.
//
// The low 255 bits are set to their maximum value (0x7f, 0xff, ..., 0xff),
// the same literal ingredient_test.go's own TestDecodeIngredientRejectsHighSInVS
// uses, rather than computed as the curve order minus the original s: vs's
// own packing (parity in bit 255, s in the low 255 bits) is only invertible
// for a genuine low-S value, where s is always below 2^255 by construction
// -- subtracting a real low-S value from the curve order can itself
// overflow into bit 255, which isLowSFromVS would then read back as part of
// the parity bit rather than of s, silently reconstructing a DIFFERENT,
// possibly-low value from the very bytes this test means to construct as
// high. Setting the low bits directly sidesteps that collision.
func TestEnvelopeRefusesHighS(t *testing.T) {
	t.Parallel()

	sponsorAcc, intent := wellFormedEnvelopeIntent(t)
	ingredient := decodeEnvelopeIngredient(t, intent)

	parity := ingredient.Action.VS[0] >> 7

	newVS := [32]byte{
		0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	}
	newVS[0] |= parity << 7
	ingredient.Action.VS = newVS

	intent.Ingredient = evm.EncodeIngredient(ingredient)

	_, err := evm.Prepare(sponsorAcc, wireEnvelope(t, intent))
	require.Error(t, err,
		"Prepare accepted an envelope whose action signature carries a high-S vs")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// Self-sponsoring must be rejected even when the action signature is valid for
// the sponsor. A signature failure must not accidentally satisfy this test.
func TestEnvelopeRefusesToEqualToTheSponsor(t *testing.T) {
	t.Parallel()

	sponsorAcc := demoAccount(t)
	sponsorPriv := demoPrivateKey(t)

	sponsorAddr, err := evm.DeriveAddress(sponsorAcc)
	require.NoError(t, err)

	action := signEnvelopeAction(t, sponsorPriv, appendixAChainID, sponsorAddr, sponsorAddr, 0,
		erc20RecipientAddress, big.NewInt(1000000000000000))

	intent := envelopeIntentFrom(evm.ActionSponsorEnvelope, sponsorAddr, evm.Ingredient{Action: &action})

	_, err = evm.Prepare(sponsorAcc, wireEnvelope(t, intent))
	require.Error(t, err,
		"Prepare accepted an envelope whose to equals the sponsor's own address")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestEnvelopeRefusesAForeignSponsorInTheDigest closes check 4: an
// ingredient signed under a digest naming a DIFFERENT sponsor than the one
// actually calling Prepare must not recover to to's own address -- to and
// the sponsor are both well-formed, distinct addresses (checks 2 and 3
// pass), only the digest's own embedded sponsor is wrong. L10: this is the
// test that must go red if check 4 is deleted.
func TestEnvelopeRefusesAForeignSponsorInTheDigest(t *testing.T) {
	t.Parallel()

	sponsorAcc := demoAccount(t)

	toPriv := envelopeSponsoredPrivateKey(t)

	toAddr, err := evm.DeriveAddress(envelopeSponsoredAccount(t))
	require.NoError(t, err)

	foreignSponsor := "0x000000000000000000000000000000000000dEaD"

	action := signEnvelopeAction(t, toPriv, appendixAChainID, toAddr, foreignSponsor, 0,
		erc20RecipientAddress, big.NewInt(1000000000000000))

	intent := envelopeIntentFrom(evm.ActionSponsorEnvelope, toAddr, evm.Ingredient{Action: &action})

	_, err = evm.Prepare(sponsorAcc, wireEnvelope(t, intent))
	require.Error(t, err,
		"Prepare accepted an ingredient signed under a digest naming a different sponsor")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestEnvelopeRefusesATupleOfAnotherChain closes check 5's first
// sub-check: an authorization tuple whose own chain id disagrees with the
// envelope's must be refused, even though the action signature and to are
// otherwise well-formed. L10: this is the test that must go red if check 5
// is deleted (the chain id half).
func TestEnvelopeRefusesATupleOfAnotherChain(t *testing.T) {
	t.Parallel()

	sponsorAcc, toAddr, ingredient := wellFormedEnvelopeParts(t)

	toPriv := envelopeSponsoredPrivateKey(t)
	wrongChainTuple := signAuthorizationTuple(t, toPriv, 1, sepoliaDelegateAddress, 1) // mainnet, not Sepolia
	ingredient.Authorization = &wrongChainTuple

	intent := envelopeIntentFrom(evm.ActionSponsorEnvelope, toAddr, ingredient)

	_, err := evm.Prepare(sponsorAcc, wireEnvelope(t, intent))
	require.Error(t, err,
		"Prepare accepted an authorization tuple naming another chain")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// A recognized chain must still reject a delegate absent from its allowlist.
func TestEnvelopeRefusesATupleWithAnUnknownDelegate(t *testing.T) {
	t.Parallel()

	sponsorAcc, toAddr, ingredient := wellFormedEnvelopeParts(t)

	toPriv := envelopeSponsoredPrivateKey(t)
	unknownDelegateTuple := signAuthorizationTuple(t, toPriv, appendixAChainID, unknownDelegateAddress, 1)
	ingredient.Authorization = &unknownDelegateTuple

	intent := envelopeIntentFrom(evm.ActionSponsorEnvelope, toAddr, ingredient)

	_, err := evm.Prepare(sponsorAcc, wireEnvelope(t, intent))
	require.Error(t, err,
		"Prepare accepted an authorization tuple naming a delegate outside the table")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestEnvelopeRefusesATupleWhoseAuthorityIsNotTo closes check 5's third
// sub-check, and it is a distinct equivalence class from the two tuple
// tests above rather than a variation of either: this tuple names the
// envelope's own chain id AND the chain's own table delegate -- both
// sub-checks that already have tests pass on it -- and the ingredient's
// action signature still recovers to to, so check 4 passes too. The only
// thing wrong with it is who signed it: a third account, neither the
// sponsor (scalar 1) nor to (scalar 2). L10: this is the test that must go
// red if check 5's authority comparison is deleted.
func TestEnvelopeRefusesATupleWhoseAuthorityIsNotTo(t *testing.T) {
	t.Parallel()

	sponsorAcc, toAddr, ingredient := wellFormedEnvelopeParts(t)

	strangerPriv, err := crypto.ToECDSA(common.LeftPadBytes(big.NewInt(3).Bytes(), 32))
	require.NoError(t, err,
		"deriving the stranger's key from scalar 3: %v", err)

	strangerTuple := signAuthorizationTuple(t, strangerPriv, appendixAChainID, sepoliaDelegateAddress, 1)
	ingredient.Authorization = &strangerTuple

	intent := envelopeIntentFrom(evm.ActionSponsorEnvelope, toAddr, ingredient)

	_, err = evm.Prepare(sponsorAcc, wireEnvelope(t, intent))
	require.Error(t, err,
		"Prepare accepted an authorization tuple whose recovered authority is not to")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestSponsorDelegationRequiresTheZeroDelegate closes check 5's own
// sponsor_delegation-side rule: its tuple's delegate must be exactly the
// zero address, not a real, table-known delegate. L10: this is the test
// that must go red if check 5 is deleted (the delegate half,
// sponsor_delegation side).
func TestSponsorDelegationRequiresTheZeroDelegate(t *testing.T) {
	t.Parallel()

	sponsorAcc := demoAccount(t)

	toPriv := envelopeSponsoredPrivateKey(t)

	toAddr, err := evm.DeriveAddress(envelopeSponsoredAccount(t))
	require.NoError(t, err)

	nonZeroDelegateTuple := signAuthorizationTuple(t, toPriv, appendixAChainID, sepoliaDelegateAddress, 2)

	intent := envelopeIntentFrom(evm.ActionSponsorDelegation, toAddr,
		evm.Ingredient{Action: nil, Authorization: &nonZeroDelegateTuple})

	_, err = evm.Prepare(sponsorAcc, wireEnvelope(t, intent))
	require.Error(t, err,
		"Prepare accepted a sponsor_delegation tuple naming a non-zero delegate")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestSponsorDelegationRefusesAnAction closes check 2's own
// sponsor_delegation-side rule: an ingredient carrying an action signature
// is refused for sponsor_delegation, which carries only a revocation
// tuple -- a revocation is not, and never becomes, a sponsored action.
func TestSponsorDelegationRefusesAnAction(t *testing.T) {
	t.Parallel()

	sponsorAcc, toAddr, ingredient := wellFormedEnvelopeParts(t)

	// ingredient already carries both an action and a zero-nonce
	// authorization from wellFormedEnvelopeParts; retarget the tuple to the
	// zero delegate (the only thing sponsor_delegation's own tuple check
	// would otherwise also refuse) so this test isolates check 2 alone.
	toPriv := envelopeSponsoredPrivateKey(t)
	zeroDelegateTuple := signAuthorizationTuple(t, toPriv, appendixAChainID,
		zeroDelegateAddress, 2)
	ingredient.Authorization = &zeroDelegateTuple

	intent := envelopeIntentFrom(evm.ActionSponsorDelegation, toAddr, ingredient)

	_, err := evm.Prepare(sponsorAcc, wireEnvelope(t, intent))
	require.Error(t, err,
		"Prepare accepted a sponsor_delegation ingredient carrying an action signature")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// SponsorEnvelope requires a signed operation; authorization alone belongs to
// SponsorDelegation and cannot cross the envelope-kind boundary.
func TestSponsorEnvelopeRefusesAnIngredientWithNoActionSignature(t *testing.T) {
	t.Parallel()

	sponsorAcc, toAddr, ingredient := wellFormedEnvelopeParts(t)
	ingredient.Action = nil

	intent := envelopeIntentFrom(evm.ActionSponsorEnvelope, toAddr, ingredient)

	_, err := evm.Prepare(sponsorAcc, wireEnvelope(t, intent))
	require.Error(t, err,
		"Prepare accepted a sponsor_envelope ingredient carrying no action signature")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestEnvelopeRefusesAZeroGasLimit closes check 6's own first refusal: an
// envelope naming no gas at all would be a transaction no node could
// execute, and the sponsor's quorum would have spent a ceremony on it. L10:
// this is the test that must go red if checkEnvelopeGas's gas-limit branch
// is deleted.
func TestEnvelopeRefusesAZeroGasLimit(t *testing.T) {
	t.Parallel()

	sponsorAcc, intent := wellFormedEnvelopeIntent(t)
	intent.Payment.Self.GasLimit = 0

	_, err := evm.Prepare(sponsorAcc, wireEnvelope(t, intent))
	require.Error(t, err, "Prepare accepted an envelope naming no gas limit")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// envelopeBuiltTypeProbeBuilt and envelopeBuiltTypeProbe read only the one
// field TestEnvelopeWithoutATupleIsTypeTwo and
// TestSponsorDelegationBuildsATypeFourTransaction need out of View's JSON
// body -- the full shape is view_envelope_test.go's own concern. Two named
// types, not one nested anonymous struct: revive's nested-structs rule.
type envelopeBuiltTypeProbeBuilt struct {
	Type int `json:"type"`
}

type envelopeBuiltTypeProbeAction struct {
	Built envelopeBuiltTypeProbeBuilt `json:"built"`
}

type envelopeBuiltTypeProbe struct {
	Action envelopeBuiltTypeProbeAction `json:"action"`
}

// TestEnvelopeWithoutATupleIsTypeTwo closes the plan's own named step: an
// account already carrying the delegate needs no authorization tuple, and
// the envelope built for it must be type 2 (DynamicFeeTx), not type 4 --
// the standard itself declares a type-4 transaction with an empty
// authorization list invalid.
func TestEnvelopeWithoutATupleIsTypeTwo(t *testing.T) {
	t.Parallel()

	sponsorAcc, toAddr, ingredient := wellFormedEnvelopeParts(t)
	ingredient.Authorization = nil

	intent := envelopeIntentFrom(evm.ActionSponsorEnvelope, toAddr, ingredient)

	view, err := (evm.Family{}).View(sponsorAcc, wireEnvelope(t, intent))
	require.NoError(t, err)
	require.Equal(t, chain.FormTransaction, view.Form,
		"an envelope always broadcasts, never an ingredient of its own")

	var probe envelopeBuiltTypeProbe

	err = json.Unmarshal(view.Body, &probe)
	require.NoError(t, err)
	require.Equal(t, 2, probe.Action.Built.Type,
		"an envelope with no authorization tuple must build a type-2 transaction")

	plan, err := evm.Prepare(sponsorAcc, wireEnvelope(t, intent))
	require.NoError(t, err)
	require.Len(t, plan.Requests, 1)
}

// TestSponsorDelegationBuildsATypeFourTransaction is
// TestEnvelopeWithoutATupleIsTypeTwo's own equivalence class from the other
// side: sponsor_delegation always carries a tuple (check 2 requires it),
// so it always builds type 4.
func TestSponsorDelegationBuildsATypeFourTransaction(t *testing.T) {
	t.Parallel()

	sponsorAcc := demoAccount(t)

	toPriv := envelopeSponsoredPrivateKey(t)

	toAddr, err := evm.DeriveAddress(envelopeSponsoredAccount(t))
	require.NoError(t, err)

	zeroDelegateTuple := signAuthorizationTuple(t, toPriv, appendixAChainID,
		zeroDelegateAddress, 2)

	intent := envelopeIntentFrom(evm.ActionSponsorDelegation, toAddr,
		evm.Ingredient{Action: nil, Authorization: &zeroDelegateTuple})

	view, err := (evm.Family{}).View(sponsorAcc, wireEnvelope(t, intent))
	require.NoError(t, err)

	var probe envelopeBuiltTypeProbe

	err = json.Unmarshal(view.Body, &probe)
	require.NoError(t, err)
	require.Equal(t, 4, probe.Action.Built.Type,
		"sponsor_delegation always carries a tuple and must build a type-4 transaction")
}

// TestAssembleEnvelopeProducesABroadcastableTransaction closes the
// Assemble half of the plan: given a genuine signature over Prepare's own
// digest, Assemble must return a transaction that decodes, whose recovered
// sender is the sponsor's own address, and whose type is 4 (the fixture
// carries an authorization tuple).
func TestAssembleEnvelopeProducesABroadcastableTransaction(t *testing.T) {
	t.Parallel()

	sponsorAcc, intent := wellFormedEnvelopeIntent(t)
	sponsorPriv := demoPrivateKey(t)

	wired := wireEnvelope(t, intent)

	plan, err := evm.Prepare(sponsorAcc, wired)
	require.NoError(t, err)

	sig, err := crypto.Sign(plan.Requests[0].Message, sponsorPriv)
	require.NoError(t, err)

	out, err := (evm.Family{}).Assemble(wired, plan, []chain.Signature{{Index: 0, Value: derFrom(t, sig)}})
	require.NoError(t, err)
	require.Equal(t, chain.FormTransaction, out.Form)

	var tx types.Transaction

	err = tx.UnmarshalBinary(out.Raw)
	require.NoError(t, err,
		"the assembled bytes do not decode as a transaction: %v", err)
	require.Equal(t, uint8(types.SetCodeTxType), tx.Type())

	signer := types.LatestSignerForChainID(tx.ChainId())

	sender, err := types.Sender(signer, &tx)
	require.NoError(t, err)

	wantAddr, err := evm.DeriveAddress(sponsorAcc)
	require.NoError(t, err)
	require.Equal(t, wantAddr, sender.Hex())
	require.Equal(t, tx.Hash().Hex(), out.TxID)
}

// A valid signature for one plan must not authorize a different envelope.
func TestAssembleEnvelopeRejectsAForeignIntent(t *testing.T) {
	t.Parallel()

	sponsorAcc, toAddr, ingredient := wellFormedEnvelopeParts(t)
	sponsorPriv := demoPrivateKey(t)

	intentA := envelopeIntentFrom(evm.ActionSponsorEnvelope, toAddr, ingredient)
	wiredA := wireEnvelope(t, intentA)

	plan, err := evm.Prepare(sponsorAcc, wiredA)
	require.NoError(t, err)

	sig, err := crypto.Sign(plan.Requests[0].Message, sponsorPriv)
	require.NoError(t, err)

	intentB := intentA
	intentB.Payment = evm.Payment{Self: &evm.SelfPayment{
		Nonce: 5, GasLimit: envelopeGasLimit,
		MaxFeePerGas: envelopeMaxFeePerGas, MaxPriorityFeePerGas: envelopeMaxPriorityFeePerGas,
	}}
	wiredB := wireEnvelope(t, intentB)

	out, err := (evm.Family{}).Assemble(wiredB, plan, []chain.Signature{{Index: 0, Value: derFrom(t, sig)}})
	require.Error(t, err,
		"Assemble accepted a plan prepared for one envelope when handed a different one: got %+v", out)
	require.ErrorIs(t, err, chain.ErrPlanMismatch)
}

// TestEnvelopeRefusesASponsoredSelfPayment closes the final adversarial
// review's finding 4 (prepare.go:543-549): EncodeIntent/DecodeIntent permit
// a Payment.Sponsored block on either envelope action just as readily as a
// Payment.Self one -- encodePayment's own exactly-one-of check does not
// know which mode an action expects, only that exactly one is present --
// and checkEnvelopeGas's own nil guard is what refuses the wire shape that
// results. No test named this before: every other envelope fixture in this
// file carries Payment.Self. L10: this is the test that must go red if
// checkEnvelopeGas's own `self == nil` branch is deleted -- self.GasLimit
// would then panic on a nil pointer instead of returning
// chain.ErrIntentInvalid.
func TestEnvelopeRefusesASponsoredSelfPayment(t *testing.T) {
	t.Parallel()

	sponsorAcc, intent := wellFormedEnvelopeIntent(t)

	sponsorAddr, err := evm.DeriveAddress(sponsorAcc)
	require.NoError(t, err)

	intent.Payment = evm.Payment{Self: nil, Sponsored: &evm.SponsoredPayment{Sponsor: sponsorAddr, DelegateNonce: 0}}

	wired := wireEnvelope(t, intent)

	var prepareErr error
	require.NotPanics(t, func() {
		_, prepareErr = evm.Prepare(sponsorAcc, wired)
	}, "Prepare must never panic on an envelope carrying a sponsored payment instead of a self payment")
	require.Error(t, prepareErr, "Prepare accepted an envelope carrying a sponsored payment instead of a self payment")
	require.ErrorIs(t, prepareErr, chain.ErrIntentInvalid)

	var viewErr error
	require.NotPanics(t, func() {
		_, viewErr = evm.View(sponsorAcc, wired)
	}, "View must never panic on an envelope carrying a sponsored payment instead of a self payment")
	require.Error(t, viewErr, "View accepted an envelope carrying a sponsored payment instead of a self payment")
	require.ErrorIs(t, viewErr, chain.ErrIntentInvalid)
}
