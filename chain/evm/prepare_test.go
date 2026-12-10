package evm_test

import (
	"bytes"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/core/types"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/evm"
)

// demoChainGID is the CAIP-2 chain id demoIntent's payload names, in the
// canonical form Intent.ChainGID must carry to agree with it.
const demoChainGID = "eip155:11155111"

// demoTokenAddress is the ERC-20 contract this package's erc20_transfer and
// erc20_approve fixtures act on throughout this file, params_test.go and
// view_test.go -- Sepolia's own USDC test deployment, so the fixture reads
// as a real ten-USDC transfer rather than an arbitrary address.
const demoTokenAddress = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238"

// demoAccount returns the account used throughout this file, assemble_test.go
// and the conformance fixture, so Prepare, View and Assemble tests speak
// about one account rather than three random ones. gPublicKeyHex is the
// SEC1 uncompressed public key for private key 1 (the generator point G),
// already defined in address_test.go: its address is the same value
// demoIntent below sends to, and it is the first case recorded in
// testdata/vectors/evm_address.json. The account carries its format -- one
// account has one format, and half the seam's checks read it before any
// family is consulted.
func demoAccount(t *testing.T) chain.Account {
	t.Helper()

	return chain.Account{
		Format:    protocol.AddressFormatEVM,
		Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
		PublicKey: mustDecodeHex(t, gPublicKeyHex),
	}
}

// demoIntent is the transfer used across this file, assemble_test.go and
// the conformance fixture: a plain, self-paid Sepolia transfer, the same
// values testdata/vectors/evm_signing_hash.json pins.
func demoIntent() evm.TxIntent {
	return evm.TxIntent{
		ChainID: 11155111, // Sepolia
		Action:  evm.ActionTransfer,
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce:                0,
			GasLimit:             21000,
			MaxFeePerGas:         "30000000000",
			MaxPriorityFeePerGas: "1500000000",
		}},
		To:    "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
		Value: "5000000000000000", // 0.005 ETH
	}
}

// wireIntent wraps payload in a chain.Intent with the Kind and ChainGID a
// real caller (the signer, driven by an already-validated
// artifacts.TransactionIntent) always sets: transfer, and the CAIP-2 id
// agreeing with the payload's own chain id. Individual tests below build
// their own chain.Intent by hand wherever they need to deviate from this --
// an unset Kind, a disagreeing ChainGID, a different payload.
func wireIntent(payload []byte) chain.Intent {
	return chain.Intent{
		ChainGID: demoChainGID,
		Kind:     evm.ActionTransfer.Kind(),
		Payload:  payload,
	}
}

// goEthereumSigningHash hashes the transaction the same values intent (or a
// mutation of demoIntent) carries with go-ethereum's own signer. It
// deliberately never calls this package's code: the tests that use it
// compare two independent roads to the same number, which is the check
// that keeps VKS signatures accepted by real nodes. The one shared step is
// the field translation, dynamicFeeTxFromIntent in chaintest_test.go, which
// knows every action the family builds a transaction for.
func goEthereumSigningHash(t *testing.T, intent evm.TxIntent) [32]byte {
	t.Helper()

	tx := dynamicFeeTxFromIntent(t, intent)

	signer := types.LatestSignerForChainID(new(big.Int).SetUint64(intent.ChainID))
	hash := signer.Hash(types.NewTx(&tx))

	return [32]byte(hash)
}

func TestPrepareProducesExactlyOneRequest(t *testing.T) {
	t.Parallel()

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)

	plan, err := evm.Prepare(demoAccount(t), wireIntent(payload))
	require.NoError(t, err)
	require.Len(t, plan.Requests, 1,
		"EVM signs one request per transaction, got %d", len(plan.Requests))
	require.Equal(t, "transaction", plan.Requests[0].Label)
	require.Len(t, plan.Requests[0].Message, 32,
		"EVM's signing request message is a 32-byte digest, got %d byte(s)", len(plan.Requests[0].Message))
}

// The signing hash must match what go-ethereum computes for the same
// transaction. This is the check that keeps VKS signatures accepted by nodes.
func TestSigningHashMatchesGoEthereum(t *testing.T) {
	t.Parallel()

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)
	plan, err := evm.Prepare(demoAccount(t), wireIntent(payload))
	require.NoError(t, err)

	want := goEthereumSigningHash(t, demoIntent())
	require.True(t, bytes.Equal(plan.Requests[0].Message, want[:]),
		"signing hash\n got %x\nwant %x", plan.Requests[0].Message, want)
}

// Independently derive the token-call digest from its destination, zero native
// value and ABI calldata, without inspecting Prepare's internal transaction.
func TestPrepareERC20TransferSignsTheTokenCall(t *testing.T) {
	t.Parallel()

	tx := evm.TxIntent{
		ChainID: 11155111,
		Action:  evm.ActionERC20Transfer,
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce:                0,
			GasLimit:             60000,
			MaxFeePerGas:         "30000000000",
			MaxPriorityFeePerGas: "1000000000",
		}},
		Token:  demoTokenAddress,
		To:     "0x8B9EfAA487bAf75a37588fa9A1603c10aF5508c2",
		Amount: "10000000", // 10 USDC, 6 decimals
	}

	payload, err := evm.EncodeIntent(tx)
	require.NoError(t, err)

	plan, err := evm.Prepare(demoAccount(t), chain.Intent{
		ChainGID: demoChainGID,
		Kind:     evm.ActionERC20Transfer.Kind(),
		Payload:  payload,
	})
	require.NoError(t, err)

	want := goEthereumSigningHash(t, tx)
	require.True(t, bytes.Equal(plan.Requests[0].Message, want[:]),
		"Prepare's digest for the erc20 transfer does not match the independently built "+
			"transaction (to=%s, value=0, data=ERC20TransferCalldata(%s, 10000000))\n got %x\nwant %x",
		demoTokenAddress, tx.To, plan.Requests[0].Message, want)
}

// sponsoredTransferIntent uses the reference transfer with a fresh authorization.
func sponsoredTransferIntent() evm.TxIntent {
	return evm.TxIntent{
		ChainID: 11155111, // Sepolia
		Action:  evm.ActionTransfer,
		Payment: evm.Payment{Sponsored: &evm.SponsoredPayment{
			Sponsor:       "0x8b353299baf186027B060E9666986EF3bB70cD65",
			DelegateNonce: 0,
			Authorization: &evm.Authorization{
				Delegate:     "0xa34E1E389097409aA65Ff374Af50B402E4A8F5C3",
				AccountNonce: 1,
			},
		}},
		To:    "0x8B9EfAA487bAf75a37588fa9A1603c10aF5508c2",
		Value: "1000000000000000", // 0.001 ETH
	}
}

// Installation requires two reproducible digests in order: the authorization
// SigHash first, then the HandleOps action digest.
func TestPrepareSponsoredTransferYieldsTwoRequestsWithAuthorization(t *testing.T) {
	t.Parallel()

	tx := sponsoredTransferIntent()

	payload, err := evm.EncodeIntent(tx)
	require.NoError(t, err)

	acc := demoAccount(t)
	plan, err := evm.Prepare(acc, chain.Intent{
		ChainGID: demoChainGID,
		Kind:     evm.ActionTransfer.Kind(),
		Payload:  payload,
	})
	require.NoError(t, err)

	require.Len(t, plan.Requests, 2,
		"a sponsored payment carrying a fresh authorization signs two requests")
	require.Equal(t, 0, plan.Requests[0].Index)
	require.Equal(t, "authorization", plan.Requests[0].Label)
	require.Equal(t, 1, plan.Requests[1].Index)
	require.Equal(t, "action", plan.Requests[1].Label)

	wantAuthDigest := evm.AuthorizationTuple{
		ChainID: 11155111, Delegate: tx.Payment.Sponsored.Authorization.Delegate,
		Nonce: tx.Payment.Sponsored.Authorization.AccountNonce,
	}.SigHash()
	require.Equal(t, wantAuthDigest[:], plan.Requests[0].Message)

	accountAddr, err := evm.DeriveAddress(acc)
	require.NoError(t, err)

	userOps := evm.PackUserOp(tx.To, big.NewInt(1000000000000000), nil)
	wantActionDigest := evm.HandleOpsDigest(tx.ChainID, accountAddr, userOps,
		tx.Payment.Sponsored.DelegateNonce, tx.Payment.Sponsored.Sponsor)
	require.Equal(t, wantActionDigest[:], plan.Requests[1].Message)
}

// TestPrepareSponsoredTransferWithoutAuthorizationYieldsOneRequest is
// TestPrepareSponsoredTransferYieldsTwoRequestsWithAuthorization's own
// equivalence class: an account already delegated carries no
// Authorization hint, and Prepare must yield exactly one request, labelled
// "action".
func TestPrepareSponsoredTransferWithoutAuthorizationYieldsOneRequest(t *testing.T) {
	t.Parallel()

	tx := sponsoredTransferIntent()
	tx.Payment.Sponsored.Authorization = nil

	payload, err := evm.EncodeIntent(tx)
	require.NoError(t, err)

	plan, err := evm.Prepare(demoAccount(t), chain.Intent{
		ChainGID: demoChainGID,
		Kind:     evm.ActionTransfer.Kind(),
		Payload:  payload,
	})
	require.NoError(t, err)

	require.Len(t, plan.Requests, 1,
		"a sponsored payment carrying no authorization signs exactly one request")
	require.Equal(t, 0, plan.Requests[0].Index)
	require.Equal(t, "action", plan.Requests[0].Label)
}

// Use a valid EIP-55 address to reach allowlist comparison rather than fail
// earlier at address-format validation.
func TestPrepareSponsoredRefusesAnUnknownDelegate(t *testing.T) {
	t.Parallel()

	tx := sponsoredTransferIntent()
	tx.Payment.Sponsored.Authorization.Delegate = unknownDelegateAddress

	payload, err := evm.EncodeIntent(tx)
	require.NoError(t, err)

	_, err = evm.Prepare(demoAccount(t), chain.Intent{
		ChainGID: demoChainGID,
		Kind:     evm.ActionTransfer.Kind(),
		Payload:  payload,
	})
	require.Error(t, err,
		"Prepare accepted an installation authorization naming a delegate outside the table")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// Networks without an allowlisted delegate must reject sponsored payments.
func TestPrepareSponsoredRefusesChainWithoutDelegate(t *testing.T) {
	t.Parallel()

	tx := sponsoredTransferIntent()
	tx.ChainID = 137 // Polygon: no delegate in the table
	tx.Payment.Sponsored.Authorization = nil

	payload, err := evm.EncodeIntent(tx)
	require.NoError(t, err)

	_, err = evm.Prepare(demoAccount(t), chain.Intent{
		ChainGID: "eip155:137",
		Kind:     evm.ActionTransfer.Kind(),
		Payload:  payload,
	})
	require.Error(t, err,
		"Prepare accepted a sponsored payment on a chain with no configured delegate")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// Mainnet installation binds both digests to chain 1, not to the Sepolia fixture.
func TestPrepareSponsoredInstallationOnMainnet(t *testing.T) {
	t.Parallel()

	tx := sponsoredTransferIntent()
	tx.ChainID = 1

	payload, err := evm.EncodeIntent(tx)
	require.NoError(t, err)

	acc := demoAccount(t)
	plan, err := evm.Prepare(acc, chain.Intent{
		ChainGID: "eip155:1",
		Kind:     evm.ActionTransfer.Kind(),
		Payload:  payload,
	})
	require.NoError(t, err)
	require.Len(t, plan.Requests, 2)

	wantAuthDigest := evm.AuthorizationTuple{
		ChainID: 1, Delegate: tx.Payment.Sponsored.Authorization.Delegate,
		Nonce: tx.Payment.Sponsored.Authorization.AccountNonce,
	}.SigHash()
	require.Equal(t, wantAuthDigest[:], plan.Requests[0].Message)

	accountAddr, err := evm.DeriveAddress(acc)
	require.NoError(t, err)

	userOps := evm.PackUserOp(tx.To, big.NewInt(1000000000000000), nil)
	wantActionDigest := evm.HandleOpsDigest(1, accountAddr, userOps,
		tx.Payment.Sponsored.DelegateNonce, tx.Payment.Sponsored.Sponsor)
	require.Equal(t, wantActionDigest[:], plan.Requests[1].Message)
}

// A sponsored account cannot also be its own sponsor.
func TestPrepareSponsoredRefusesSelfSponsoring(t *testing.T) {
	t.Parallel()

	acc := demoAccount(t)
	ownAddr, err := evm.DeriveAddress(acc)
	require.NoError(t, err)

	tx := sponsoredTransferIntent()
	tx.Payment.Sponsored.Authorization = nil
	tx.Payment.Sponsored.Sponsor = ownAddr

	payload, err := evm.EncodeIntent(tx)
	require.NoError(t, err)

	_, err = evm.Prepare(acc, chain.Intent{
		ChainGID: demoChainGID,
		Kind:     evm.ActionTransfer.Kind(),
		Payload:  payload,
	})
	require.Error(t, err,
		"Prepare accepted a sponsor equal to the account's own address")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestPrepareSponsoredRefusesAMalformedSponsorAddress is
// TestPrepareSponsoredRefusesSelfSponsoring's own equivalence class: a
// sponsor that is not "0x" followed by 40 hex characters at all, distinct
// from one that is well-formed but equal to the account's own address.
func TestPrepareSponsoredRefusesAMalformedSponsorAddress(t *testing.T) {
	t.Parallel()

	tx := sponsoredTransferIntent()
	tx.Payment.Sponsored.Authorization = nil
	tx.Payment.Sponsored.Sponsor = "not-an-address"

	payload, err := evm.EncodeIntent(tx)
	require.NoError(t, err)

	_, err = evm.Prepare(demoAccount(t), chain.Intent{
		ChainGID: demoChainGID,
		Kind:     evm.ActionTransfer.Kind(),
		Payload:  payload,
	})
	require.Error(t, err,
		"Prepare accepted a malformed sponsor address")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// Revocation signs authorization to the zero address, not the installed delegate.
func TestPrepareDelegationSignsTheRevocationTuple(t *testing.T) {
	t.Parallel()

	tx := evm.TxIntent{
		ChainID: 11155111, Action: evm.ActionDelegation,
		Payment: evm.Payment{Self: nil, Sponsored: nil},
		To:      "", Value: "", Token: "", Spender: "", Amount: "",
		AccountNonce: 2,
	}

	payload, err := evm.EncodeIntent(tx)
	require.NoError(t, err)

	plan, err := evm.Prepare(demoAccount(t), chain.Intent{
		ChainGID: demoChainGID,
		Kind:     evm.ActionDelegation.Kind(),
		Payload:  payload,
	})
	require.NoError(t, err)

	require.Len(t, plan.Requests, 1,
		"a delegation intent must sign exactly one request")
	require.Equal(t, "authorization", plan.Requests[0].Label,
		"a delegation's request must be labelled \"authorization\", not \"transaction\"")

	want := evm.AuthorizationTuple{
		ChainID: 11155111, Delegate: "0x0000000000000000000000000000000000000000", Nonce: 2,
		YParity: 0, R: [32]byte{}, S: [32]byte{},
	}.SigHash()

	require.Equal(t, want[:], plan.Requests[0].Message,
		"the delegation's signing message must be the revocation tuple's own SigHash")
}

// EIP-7702 gives chain_id 0 in an
// authorization tuple a standardised meaning -- valid on every chain, not
// only the one the wrapper claims -- so it must be refused for
// Action.Delegation exactly as it already was for the three paying
// actions, not only inside buildDynamicFeeTx (which delegation never
// reaches). The wrapper must claim "eip155:0" too: admission
// (chain.AdmitAccount) does not refuse it on its own -- EVM's Networks()
// answers an empty References list, a deliberate wildcard for "any eip155
// reference" -- and checkChainGIDAgreement only requires the wrapper and
// the payload to agree with each other, which "eip155:0" over a
// chain-id-0 payload trivially does; rebuildTransaction's own zero check
// is what refuses it after that.
func TestPrepareDelegationRefusesChainIDZero(t *testing.T) {
	t.Parallel()

	payload, err := evm.EncodeIntent(evm.TxIntent{
		ChainID: 0, Action: evm.ActionDelegation,
		Payment: evm.Payment{Self: nil, Sponsored: nil},
		To:      "", Value: "", Token: "", Spender: "", Amount: "",
		AccountNonce: 2,
	})
	require.NoError(t, err)

	_, err = evm.Prepare(demoAccount(t), chain.Intent{
		ChainGID: "eip155:0",
		Kind:     evm.ActionDelegation.Kind(),
		Payload:  payload,
	})
	require.Error(t, err,
		"Prepare accepted a delegation payload naming chain id 0")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestPrepareReturnsTheGivenAccountUnchanged catches a plan built with a
// zero-value, swapped or otherwise mangled Account -- the plan-key binding
// Assemble relies on to recover the parity bit is otherwise unverified by
// anything in this package.
func TestPrepareReturnsTheGivenAccountUnchanged(t *testing.T) {
	t.Parallel()

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)

	acc := demoAccount(t)
	plan, err := evm.Prepare(acc, wireIntent(payload))
	require.NoError(t, err)
	require.False(t,
		plan.Account.Format != acc.Format ||
			plan.Account.Suite != acc.Suite ||
			!bytes.Equal(plan.Account.PublicKey, acc.PublicKey),
		"plan.Account = %+v, want %+v", plan.Account, acc)
}

// TestPrepareRejectsWrongSuite mirrors address_test.go's
// TestDeriveAddressRejectsASuiteTheFormatDoesNotDerive for Prepare's own
// guard: a same-curve-different-suite account (Schnorr, also on secp256k1)
// and a foreign-curve account (EdDSA) must both be refused before the
// transaction is ever built -- EVM's digest does not depend on the key at
// all, so nothing else in this package would notice the guard going
// missing.
func TestPrepareRejectsWrongSuite(t *testing.T) {
	t.Parallel()

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)

	cases := map[string]protocol.Suite{
		"same curve, wrong suite (Schnorr)": protocol.SuiteCBMPCSchnorrMPACv1,
		"foreign curve (EdDSA)":             protocol.SuiteCBMPCEddsaMPACv1,
	}

	for name, suite := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			acc := chain.Account{
				Format:    protocol.AddressFormatEVM,
				Suite:     suite,
				PublicKey: mustDecodeHex(t, gPublicKeyHex),
			}
			_, err := evm.Prepare(acc, wireIntent(payload))
			require.Error(t, err,
				"want error for suite %q, got nil", suite)
			require.ErrorIs(t, err, chain.ErrSuiteMismatch,
				"want chain.ErrSuiteMismatch, got %v", err)
		})
	}
}

// TestPrepareRejectsBadPublicKey is the companion to
// TestPrepareRejectsWrongSuite: a suite on the right curve but a malformed
// key (here, a compressed point) must also be rejected before the
// transaction is built.
func TestPrepareRejectsBadPublicKey(t *testing.T) {
	t.Parallel()

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)

	acc := chain.Account{
		Format:    protocol.AddressFormatEVM,
		Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
		PublicKey: make([]byte, 33),
	}
	_, err = evm.Prepare(acc, wireIntent(payload))
	require.Error(t, err,
		"want error for a malformed public key, got nil")
	require.ErrorIs(t, err, chain.ErrPublicKeyMalformed)
}

// nonce_init is unsupported here. The
// payload is deliberately not a valid TxIntent at all, to prove the Kind
// check runs before any parsing is attempted.
func TestPrepareRefusesNonceInit(t *testing.T) {
	t.Parallel()

	_, err := evm.Prepare(demoAccount(t), chain.Intent{
		ChainGID: demoChainGID,
		Kind:     protocol.IntentKind("nonce_init"),
		Payload:  []byte("not a valid TxIntent payload"),
	})
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrKindUnsupported)
}

// TestPrepareRefusesUnsetKind is TestPrepareRefusesNonceInit's companion:
// an Intent{} zero value has an empty Kind, which must be refused exactly
// like any other kind EVM does not implement, not treated as an implicit
// transfer.
func TestPrepareRefusesUnsetKind(t *testing.T) {
	t.Parallel()

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)

	_, err = evm.Prepare(demoAccount(t), chain.Intent{ChainGID: demoChainGID, Payload: payload})
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrKindUnsupported)
}

// The payload's action must agree with the wrapper's
// Kind, the same discipline the chain id agreement below already holds --
// without it, a hostile hub could wrap an erc20_approve payload in an
// intent whose Kind claims "transfer", and a caller reading only Kind (a
// hub rendering a menu, chain.View.Kind) would never see the disagreement.
func TestPrepareRefusesAnIntentKindDisagreeingWithThePayload(t *testing.T) {
	t.Parallel()

	payload, err := evm.EncodeIntent(evm.TxIntent{
		ChainID: 11155111,
		Action:  evm.ActionERC20Transfer,
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce: 0, GasLimit: 60000,
			MaxFeePerGas: "30000000000", MaxPriorityFeePerGas: "1000000000",
		}},
		Token:  demoTokenAddress,
		To:     "0x8B9EfAA487bAf75a37588fa9A1603c10aF5508c2",
		Amount: "10000000",
	})
	require.NoError(t, err)

	_, err = evm.Prepare(demoAccount(t), chain.Intent{
		ChainGID: demoChainGID,
		Kind:     evm.ActionTransfer.Kind(), // claims a plain transfer over an erc20_transfer payload
		Payload:  payload,
	})
	require.Error(t, err,
		"Prepare accepted an intent whose Kind disagrees with its payload's own action")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// The payload's numeric
// chain id and the intent's CAIP-2 chain_gid must agree before any digest
// is computed. Sepolia's payload (11155111) under a mainnet claim
// (eip155:1) must be refused. The refusal is the payload-level sentinel,
// chain.ErrIntentInvalid: the disagreement is a property of the payload,
// which decodes to a transaction the intent it travels in does not name.
func TestChainIDInPayloadMustMatchChainGID(t *testing.T) {
	t.Parallel()

	payload, err := evm.EncodeIntent(demoIntent()) // payload's ChainID is 11155111 (Sepolia)
	require.NoError(t, err)

	_, err = evm.Prepare(demoAccount(t), chain.Intent{
		ChainGID: "eip155:1", // claims mainnet
		Kind:     evm.ActionTransfer.Kind(),
		Payload:  payload,
	})
	require.Error(t, err,
		"Prepare accepted a payload whose chain id disagrees with the intent's chain_gid")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestChainIDAgreementRejectsMalformedGIDs closes the gate review's own
// named cases: a missing reference, a non-numeric one, a differently
// formatted one, and a namespace whose case does not match. The two doors
// split them: a chain id outside the account's namespace -- a wrong-case or
// foreign namespace, a missing reference -- is the admission door's answer
// (chain.ErrChainGIDUnsupported), refused before the payload is
// even decoded, while a same-namespace reference that cannot equal the
// payload's canonical chain id is the agreement door's
// (chain.ErrIntentInvalid). Both sentinels are pinned per case so neither
// door can swallow the other's inputs silently.
func TestChainIDAgreementRejectsMalformedGIDs(t *testing.T) {
	t.Parallel()

	payload, err := evm.EncodeIntent(demoIntent()) // payload's ChainID is 11155111
	require.NoError(t, err)

	cases := []struct {
		gid      string
		sentinel error
	}{
		{gid: "eip155:", sentinel: chain.ErrChainGIDUnsupported},
		{gid: "eip155:abc", sentinel: chain.ErrIntentInvalid},
		{gid: "eip155:0x1", sentinel: chain.ErrIntentInvalid},
		{gid: "eip155:011155111", sentinel: chain.ErrIntentInvalid},
		{gid: "EIP155:11155111", sentinel: chain.ErrChainGIDUnsupported},
		{gid: "bip122:11155111", sentinel: chain.ErrChainGIDUnsupported},
	}

	for _, tc := range cases {
		t.Run(tc.gid, func(t *testing.T) {
			t.Parallel()

			_, err := evm.Prepare(demoAccount(t), chain.Intent{
				ChainGID: tc.gid,
				Kind:     evm.ActionTransfer.Kind(),
				Payload:  payload,
			})
			require.Error(t, err,
				"Prepare accepted malformed chain_gid %q", tc.gid)
			require.ErrorIs(t, err, tc.sentinel,
				"Prepare refused %q with the wrong door's sentinel", tc.gid)
		})
	}
}

// A foreign namespace must fail admission before payload decoding.
func TestPrepareRefusesAWellFormedChainIDOfAnotherNamespace(t *testing.T) {
	t.Parallel()

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)

	intent := chain.Intent{
		ChainGID: "bip122:000000000019d6689c085ae165831e93",
		Kind:     evm.ActionTransfer.Kind(),
		Payload:  payload,
	}

	_, prepErr := evm.Prepare(demoAccount(t), intent)
	require.ErrorIs(t, prepErr, chain.ErrChainGIDUnsupported,
		"Prepare took a bip122 chain id for an EVM account")

	_, viewErr := (evm.Family{}).View(demoAccount(t), intent)
	require.ErrorIs(t, viewErr, chain.ErrChainGIDUnsupported,
		"View rendered a bip122 chain id for an EVM account")
}

// A self-consistent key and suite do not make a foreign address format valid.
func TestPrepareRefusesAnAccountOfAnotherFamily(t *testing.T) {
	t.Parallel()

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)

	intent := wireIntent(payload)

	cases := []struct {
		name string
		acc  chain.Account
	}{
		{
			name: "tron format, same ECDSA suite",
			acc: chain.Account{
				Format:    protocol.AddressFormatTron,
				Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
				PublicKey: mustDecodeHex(t, gPublicKeyHex),
			},
		},
		{
			name: "p2wpkh format, matching ECDSA suite, other family",
			acc:  accountOf(t, protocol.AddressFormatP2WPKH),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, prepErr := evm.Prepare(tc.acc, intent)
			require.ErrorIs(t, prepErr, chain.ErrUnsupportedAddressFormat,
				"Prepare accepted an account of another family")

			_, viewErr := (evm.Family{}).View(tc.acc, intent)
			require.ErrorIs(t, viewErr, chain.ErrUnsupportedAddressFormat,
				"View accepted an account of another family")
		})
	}
}

// accountOf builds a well-formed account of any declared format from the
// shared G key: the suite comes from the format's own row in the protocol
// table, so the account passes every account-level check whatever family
// it belongs to.
func accountOf(t *testing.T, format protocol.AddressFormat) chain.Account {
	t.Helper()

	acc, err := chain.NewAccount(format, mustDecodeHex(t, gPublicKeyHex))
	require.NoError(t, err, "building the G account for format %q", format)

	return acc
}

// Empty chain IDs are outside every network set and must fail admission.
func TestPrepareRefusesAnEmptyChainGID(t *testing.T) {
	t.Parallel()

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)

	_, err = evm.Prepare(demoAccount(t), chain.Intent{Kind: evm.ActionTransfer.Kind(), Payload: payload})
	require.ErrorIs(t, err, chain.ErrChainGIDUnsupported,
		"Prepare accepted an intent with no chain_gid set")
}

func TestPrepareRejects(t *testing.T) {
	t.Parallel()

	cases := map[string]func(i *evm.TxIntent){
		"contract creation": func(i *evm.TxIntent) { i.To = "" },
		"bad to":            func(i *evm.TxIntent) { i.To = "0xnothex" },
		"negative value":    func(i *evm.TxIntent) { i.Value = "-1" },
		"non-decimal value": func(i *evm.TxIntent) { i.Value = "1e18" },
		"zero chain id":     func(i *evm.TxIntent) { i.ChainID = 0 },
		"zero gas":          func(i *evm.TxIntent) { i.Payment.Self.GasLimit = 0 },
		"tip above cap": func(i *evm.TxIntent) {
			i.Payment.Self.MaxPriorityFeePerGas = "60000000000"
		},
		// A value with a leading "+" or leading zeros is not
		// the canonical spelling this module's canon requires -- SetString
		// tolerates both, and each would give one transaction two (or three)
		// distinct payload byte strings, and therefore two distinct
		// TransactionIntent hashes.
		"leading plus":     func(i *evm.TxIntent) { i.Value = "+5000000000000000" },
		"leading zero":     func(i *evm.TxIntent) { i.Value = "0005000000000000000" },
		"underscore digit": func(i *evm.TxIntent) { i.Value = "5_000000000000000" },
		"embedded space":   func(i *evm.TxIntent) { i.Value = " 5000000000000000" },
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			in := demoIntent()
			mutate(&in)

			payload, err := evm.EncodeIntent(in)
			if err != nil {
				return // rejected at encode time is also correct
			}
			// The wrapper carries the payload's own chain id: this table
			// tests payload validation; an empty ID would fail earlier at admission.
			_, err = evm.Prepare(demoAccount(t), chain.Intent{
				ChainGID: demoChainGID,
				Kind:     evm.ActionTransfer.Kind(),
				Payload:  payload,
			})
			require.Error(t, err,
				"Prepare accepted an invalid intent")
			require.ErrorIs(t, err, chain.ErrIntentInvalid)
		})
	}
}

// Every wei field must reject values outside uint256 before signing is requested.
func TestPrepareRejectsOversizedWeiFields(t *testing.T) {
	t.Parallel()

	twoTo256 := new(big.Int).Lsh(big.NewInt(1), 256).String() // 2^256: one bit past the EVM word

	cases := map[string]func(i *evm.TxIntent){
		"value":           func(i *evm.TxIntent) { i.Value = twoTo256 },
		"max_fee_per_gas": func(i *evm.TxIntent) { i.Payment.Self.MaxFeePerGas = twoTo256 },
		// max_fee_per_gas is bumped to the same oversized value here too, so
		// the pre-existing "tip exceeds cap" check cannot be the reason
		// Prepare refuses: without it, an oversized tip alone happens to be
		// caught by that unrelated comparison (tip > cap) even without a
		// 256-bit bound, which would make this subtest pass for the wrong
		// reason on the very code this test exists to catch.
		"max_priority_fee_per_gas": func(i *evm.TxIntent) {
			i.Payment.Self.MaxFeePerGas = twoTo256
			i.Payment.Self.MaxPriorityFeePerGas = twoTo256
		},
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			in := demoIntent()
			mutate(&in)

			payload, err := evm.EncodeIntent(in)
			require.NoError(t, err)

			// The wrapper carries the payload's own chain id, so the refusal
			// below is the payload door's (see TestPrepareRejects).
			_, err = evm.Prepare(demoAccount(t), chain.Intent{
				ChainGID: demoChainGID,
				Kind:     evm.ActionTransfer.Kind(),
				Payload:  payload,
			})
			require.Error(t, err,
				"Prepare accepted a %s of 2^256, past the EVM's 256-bit word", name)
			require.ErrorIs(t, err, chain.ErrIntentInvalid)
		})
	}
}

type evmSigningHashVectorFile struct {
	Note  string                    `json:"note"`
	Cases []evmSigningHashVectorRow `json:"cases"`
}

type evmSigningHashVectorRow struct {
	Name        string `json:"name"`
	PayloadHex  string `json:"payload_hex"`
	SigningHash string `json:"signing_hash"`
}

// TestVectorFileReproducesTheSigningHash reads
// testdata/vectors/evm_signing_hash.json and checks that decoding its
// recorded payload and running it through Prepare reproduces its recorded
// signing hash. Without this test the vector file is a comment nobody
// checks, not a check.
func TestVectorFileReproducesTheSigningHash(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("testdata/vectors/evm_signing_hash.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file evmSigningHashVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)
	require.Len(t, file.Cases, 1,
		"evm_signing_hash.json has %d cases, want 1: a case was added or removed. "+
			"Update this count deliberately.", len(file.Cases))

	for _, tc := range file.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()

			payload := mustDecodeHex(t, tc.PayloadHex)
			plan, err := evm.Prepare(demoAccount(t), wireIntent(payload))
			require.NoError(t, err,
				"Prepare: %v", err)

			wantHash := mustDecodeHex(t, tc.SigningHash)
			require.True(t, bytes.Equal(plan.Requests[0].Message, wantHash),
				"signing hash\n got %x\nwant %s", plan.Requests[0].Message, tc.SigningHash)
		})
	}
}
