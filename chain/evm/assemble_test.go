package evm_test

import (
	"crypto/ecdsa"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/evm"
)

// derFixture independently models the ASN.1 SEQUENCE{r, s} signature encoding.
type derFixture struct {
	R *big.Int
	S *big.Int
}

// derFrom strips the recovery byte crypto.Sign helpfully supplies and
// re-encodes r and s as the DER SEQUENCE the MPC backend actually returns.
// Every test below goes through it: fed the 65-byte form, Assemble would
// never run the parity search -- the search is the thing under test.
func derFrom(t *testing.T, sig65 []byte) []byte {
	t.Helper()
	require.Len(t, sig65, 65,
		"derFrom: signature has length %d, want 65", len(sig65))

	der, err := asn1.Marshal(derFixture{
		R: new(big.Int).SetBytes(sig65[:32]),
		S: new(big.Int).SetBytes(sig65[32:64]),
	})
	require.NoError(t, err,
		"derFrom: asn1.Marshal: %v", err)

	return der
}

// demoPrivateKey returns the private key behind demoAccount's public key:
// scalar 1, the secp256k1 generator point G. gPublicKeyHex (address_test.go)
// already records that this is G's uncompressed SEC1 encoding; this check
// confirms the derivation used here reproduces the very same bytes, so a
// mistake in deriving the private key from the scalar cannot silently hand
// every test in this file a key that doesn't match demoAccount at all.
func demoPrivateKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	priv, err := crypto.ToECDSA(common.LeftPadBytes(big.NewInt(1).Bytes(), 32))
	require.NoError(t, err,
		"demoPrivateKey: deriving from scalar 1: %v", err)

	got := hex.EncodeToString(crypto.FromECDSAPub(&priv.PublicKey))
	require.Equal(t, gPublicKeyHex, got,
		"demoPrivateKey: public key %s does not match gPublicKeyHex %s", got, gPublicKeyHex)

	return priv
}

func TestAssembleProducesATxTheNetworkWouldAccept(t *testing.T) {
	t.Parallel()

	priv := demoPrivateKey(t)
	acc := demoAccount(t)

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)
	intent := wireIntent(payload)
	plan, err := evm.Prepare(acc, intent)
	require.NoError(t, err)

	sig65, err := crypto.Sign(plan.Requests[0].Message, priv)
	require.NoError(t, err)
	out, err := (evm.Family{}).Assemble(intent, plan,
		[]chain.Signature{{Index: 0, Value: derFrom(t, sig65)}})
	require.NoError(t, err)

	var tx types.Transaction

	err = tx.UnmarshalBinary(out.Raw)
	require.NoError(t, err,
		"the assembled bytes do not decode as a transaction: %v", err)

	signer := types.LatestSignerForChainID(tx.ChainId())

	sender, err := types.Sender(signer, &tx)
	require.NoError(t, err,
		"recovering the sender from the assembled transaction: %v", err)

	wantAddr, err := evm.DeriveAddress(acc)
	require.NoError(t, err)
	require.Equal(t, wantAddr, sender.Hex(),
		"sender recovered from the assembled tx = %s, want the account's own address %s",
		sender.Hex(), wantAddr)
	require.Equal(t, tx.Hash().Hex(), out.TxID,
		"TxID = %s, want %s", out.TxID, tx.Hash().Hex())
}

// The parity search must be a search that can fail, not a fallback to zero:
// a signature made by a key other than the plan's account must be rejected,
// not silently attached with whichever v happens to be tried first.
func TestAssembleRejectsASignatureFromAnotherKey(t *testing.T) {
	t.Parallel()

	acc := demoAccount(t)

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)
	intent := wireIntent(payload)
	plan, err := evm.Prepare(acc, intent)
	require.NoError(t, err)

	other, err := crypto.GenerateKey()
	require.NoError(t, err)

	sig65, err := crypto.Sign(plan.Requests[0].Message, other)
	require.NoError(t, err)
	_, err = (evm.Family{}).Assemble(intent, plan,
		[]chain.Signature{{Index: 0, Value: derFrom(t, sig65)}})
	require.Error(t, err,
		"Assemble accepted a signature made by a key other than the plan's account")
}

// The plan's digest, not just any digest: a signature made with the right
// key but over a different transaction's hash must also be rejected.
func TestAssembleRejectsASignatureOverAnotherDigest(t *testing.T) {
	t.Parallel()

	priv := demoPrivateKey(t)
	acc := demoAccount(t)

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)
	intent := wireIntent(payload)
	plan, err := evm.Prepare(acc, intent)
	require.NoError(t, err)

	other := demoIntent()
	other.Payment.Self.Nonce++ // a different transaction, therefore a different digest

	otherPayload, err := evm.EncodeIntent(other)
	require.NoError(t, err)
	otherPlan, err := evm.Prepare(acc, wireIntent(otherPayload))
	require.NoError(t, err)

	sig65, err := crypto.Sign(otherPlan.Requests[0].Message, priv)
	require.NoError(t, err)
	_, err = (evm.Family{}).Assemble(intent, plan,
		[]chain.Signature{{Index: 0, Value: derFrom(t, sig65)}})
	require.Error(t, err,
		"Assemble accepted a signature made over a different transaction's digest")
}

func TestAssembleRejectsTheWrongSignatureCount(t *testing.T) {
	t.Parallel()

	priv := demoPrivateKey(t)
	acc := demoAccount(t)

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)
	intent := wireIntent(payload)
	plan, err := evm.Prepare(acc, intent)
	require.NoError(t, err)

	sig65, err := crypto.Sign(plan.Requests[0].Message, priv)
	require.NoError(t, err)

	_, err = (evm.Family{}).Assemble(intent, plan, nil)
	require.Error(t, err,
		"Assemble accepted zero signatures for a plan with a single request")
	require.ErrorIs(t, err, chain.ErrSignatureCountMismatch)

	der := derFrom(t, sig65)
	_, err = (evm.Family{}).Assemble(intent, plan, []chain.Signature{
		{Index: 0, Value: der},
		{Index: 0, Value: der}, // two signatures for a plan with one request
	})
	require.Error(t, err,
		"Assemble accepted two signatures for a plan with a single request")
	require.ErrorIs(t, err, chain.ErrSignatureCountMismatch)
}

// TestAssembleRejectsAnUnknownSignatureIndex closes CheckCoverage's third
// failure mode for EVM specifically: a signature answering an index the
// plan never asked for.
func TestAssembleRejectsAnUnknownSignatureIndex(t *testing.T) {
	t.Parallel()

	priv := demoPrivateKey(t)
	acc := demoAccount(t)

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)
	intent := wireIntent(payload)
	plan, err := evm.Prepare(acc, intent)
	require.NoError(t, err)

	sig65, err := crypto.Sign(plan.Requests[0].Message, priv)
	require.NoError(t, err)

	_, err = (evm.Family{}).Assemble(intent, plan,
		[]chain.Signature{{Index: 5, Value: derFrom(t, sig65)}})
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrSignatureIndexUnknown)
}

// Assembly must independently reject high-S signatures, which Ethereum nodes
// reject regardless of any normalization promised by the signature producer.
func TestAssembleRejectsHighS(t *testing.T) {
	t.Parallel()

	priv := demoPrivateKey(t)
	acc := demoAccount(t)

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)
	intent := wireIntent(payload)
	plan, err := evm.Prepare(acc, intent)
	require.NoError(t, err)

	sig65, err := crypto.Sign(plan.Requests[0].Message, priv)
	require.NoError(t, err)

	// Flip s to its high-S complement: n - s, where n is the curve order.
	// go-ethereum's Sign always returns the low-S candidate, so this is the
	// only way to construct a high-S fixture without a non-normalising
	// signer of our own.
	s := new(big.Int).SetBytes(sig65[32:64])
	order := crypto.S256().Params().N
	highS := new(big.Int).Sub(order, s)

	der, err := asn1.Marshal(derFixture{
		R: new(big.Int).SetBytes(sig65[:32]),
		S: highS,
	})
	require.NoError(t, err,
		"asn1.Marshal: %v", err)
	_, err = (evm.Family{}).Assemble(intent, plan, []chain.Signature{{Index: 0, Value: der}})
	require.Error(t, err,
		"Assemble accepted a high-S signature")
}

// A genuine signature for one plan must not authorize a different intent.
func TestAssembleRejectsAForeignIntent(t *testing.T) {
	t.Parallel()

	priv := demoPrivateKey(t)
	acc := demoAccount(t)

	payloadA, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)
	intentA := wireIntent(payloadA)
	plan, err := evm.Prepare(acc, intentA)
	require.NoError(t, err)

	sig65, err := crypto.Sign(plan.Requests[0].Message, priv)
	require.NoError(t, err)

	foreign := demoIntent()
	foreign.To = "0x000000000000000000000000000000000000dEaD"
	foreign.Value = "9000000000000000000" // 9 ETH, not the 0.005 ETH the plan's digest signs for

	payloadB, err := evm.EncodeIntent(foreign)
	require.NoError(t, err)
	intentB := wireIntent(payloadB)

	out, err := (evm.Family{}).Assemble(intentB, plan, []chain.Signature{{Index: 0, Value: derFrom(t, sig65)}})
	require.Error(t, err,
		"Assemble accepted a plan prepared for one intent when handed a different one: "+
			"got a broadcastable transaction %+v for a signature that was never made over it", out)
	require.ErrorIs(t, err, chain.ErrPlanMismatch)
}

// TestAssembleRejectsNonceInitAtAssembly is the assembly-time half of the
// Kind guard: Prepare and View already refuse nonce_init before
// Assemble is reached, but Assemble itself used to apply no Kind check at
// all -- reachable if a caller ever rebuilds an Intent independently for
// each of the three calls (persistence and retry are named exactly this
// risk in the plan's own global constraints).
func TestAssembleRejectsNonceInitAtAssembly(t *testing.T) {
	t.Parallel()

	priv := demoPrivateKey(t)
	acc := demoAccount(t)

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)
	plan, err := evm.Prepare(acc, wireIntent(payload))
	require.NoError(t, err)

	sig65, err := crypto.Sign(plan.Requests[0].Message, priv)
	require.NoError(t, err)

	_, err = (evm.Family{}).Assemble(chain.Intent{
		ChainGID: demoChainGID,
		Kind:     protocol.IntentKind("nonce_init"),
		Payload:  payload,
	}, plan, []chain.Signature{{Index: 0, Value: derFrom(t, sig65)}})
	require.Error(t, err,
		"Assemble accepted an intent whose Kind is nonce_init")
	require.ErrorIs(t, err, chain.ErrKindUnsupported)
}

// A revocation produces authorization only, with its signing hash as TxID.
func TestAssembleDelegationProducesAnIngredient(t *testing.T) {
	t.Parallel()

	priv := demoPrivateKey(t)
	acc := demoAccount(t)

	tx := evm.TxIntent{
		ChainID: 11155111, Action: evm.ActionDelegation,
		Payment: evm.Payment{Self: nil, Sponsored: nil},
		To:      "", Value: "", Token: "", Spender: "", Amount: "",
		AccountNonce: 2,
	}

	payload, err := evm.EncodeIntent(tx)
	require.NoError(t, err)

	intent := chain.Intent{ChainGID: demoChainGID, Kind: evm.ActionDelegation.Kind(), Payload: payload}

	plan, err := evm.Prepare(acc, intent)
	require.NoError(t, err)

	sig65, err := crypto.Sign(plan.Requests[0].Message, priv)
	require.NoError(t, err)

	out, err := (evm.Family{}).Assemble(intent, plan, []chain.Signature{{Index: 0, Value: derFrom(t, sig65)}})
	require.NoError(t, err)
	require.Equal(t, chain.FormIngredient, out.Form)
	require.Equal(t, "0x"+hex.EncodeToString(plan.Requests[0].Message), out.TxID)

	ingredient, err := evm.DecodeIngredient(out.Raw)
	require.NoError(t, err)
	require.Nil(t, ingredient.Action,
		"a pure revocation's ingredient carries no action signature")
	require.NotNil(t, ingredient.Authorization)
	require.Equal(t, uint64(11155111), ingredient.Authorization.ChainID)
	require.Equal(t, "0x0000000000000000000000000000000000000000", ingredient.Authorization.Delegate)
	require.Equal(t, uint64(2), ingredient.Authorization.Nonce)

	wantAddr, err := evm.DeriveAddress(acc)
	require.NoError(t, err)

	authority, err := ingredient.Authorization.Authority()
	require.NoError(t, err)
	require.Equal(t, wantAddr, authority,
		"the assembled tuple's own authority must recover the plan's account")
}

// Assembly must reject a mainnet wrapper around a Sepolia payload, just as
// preparation does, before attaching any signature.
func TestAssembleRejectsChainGIDDisagreementAtAssembly(t *testing.T) {
	t.Parallel()

	priv := demoPrivateKey(t)
	acc := demoAccount(t)

	payload, err := evm.EncodeIntent(demoIntent()) // payload's own chain id is Sepolia (11155111)
	require.NoError(t, err)
	plan, err := evm.Prepare(acc, wireIntent(payload))
	require.NoError(t, err)

	sig65, err := crypto.Sign(plan.Requests[0].Message, priv)
	require.NoError(t, err)

	_, err = (evm.Family{}).Assemble(chain.Intent{
		ChainGID: "eip155:1", // claims mainnet over the Sepolia payload above
		Kind:     evm.ActionTransfer.Kind(),
		Payload:  payload,
	}, plan, []chain.Signature{{Index: 0, Value: derFrom(t, sig65)}})
	require.Error(t, err,
		"Assemble accepted a chain_gid that disagrees with the payload's own chain id")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// Empty coverage must return an error rather than permit indexing an empty plan.
func TestAssembleRejectsAnEmptyPlan(t *testing.T) {
	t.Parallel()

	require.NotPanics(t, func() {
		_, err := (evm.Family{}).Assemble(chain.Intent{}, chain.SigningPlan{}, nil)
		require.Error(t, err,
			"Assemble accepted an empty plan and an empty signature list")
		require.ErrorIs(t, err, chain.ErrSignatureCountMismatch)
	})
}

// TestAssembleRefusesAMislabelledPlan pins the label as part of the plan's
// shape, not decoration: it is what routes the manager's audit trail, and a
// plan whose single request carries another family's label -- or none --
// was not built by this package's Prepare. The signature below is valid
// over the plan's own digest, so nothing but the label is wrong; the
// refusal must still come, and must not repeat the plan's string back,
// because a plan reaching Assemble may come from an untrusted hub.
func TestAssembleRefusesAMislabelledPlan(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"another family's label": "input 0",
		"no label at all":        "",
	}

	for name, label := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			priv := demoPrivateKey(t)
			acc := demoAccount(t)

			payload, err := evm.EncodeIntent(demoIntent())
			require.NoError(t, err)
			intent := wireIntent(payload)
			plan, err := evm.Prepare(acc, intent)
			require.NoError(t, err)

			sig65, err := crypto.Sign(plan.Requests[0].Message, priv)
			require.NoError(t, err)

			mislabelled := plan
			mislabelled.Requests = append([]chain.SigningRequest(nil), plan.Requests...)
			mislabelled.Requests[0].Label = label

			_, err = (evm.Family{}).Assemble(intent, mislabelled,
				[]chain.Signature{{Index: 0, Value: derFrom(t, sig65)}})
			require.ErrorIs(t, err, chain.ErrPlanMismatch)

			if label != "" {
				require.NotContains(t, err.Error(), label,
					"a refusal must not echo the plan's own strings back")
			}
		})
	}
}

// A foreign address format must be rejected even when its key uses the same curve.
func TestAssembleRefusesAnAccountOfAnotherFamily(t *testing.T) {
	t.Parallel()

	priv := demoPrivateKey(t)
	acc := demoAccount(t)

	payload, err := evm.EncodeIntent(demoIntent())
	require.NoError(t, err)
	plan, err := evm.Prepare(acc, wireIntent(payload))
	require.NoError(t, err)

	sig65, err := crypto.Sign(plan.Requests[0].Message, priv)
	require.NoError(t, err)

	foreign := plan.Account
	foreign.Format = protocol.AddressFormatTron
	plan.Account = foreign

	_, err = (evm.Family{}).Assemble(wireIntent(payload), plan, []chain.Signature{{Index: 0, Value: derFrom(t, sig65)}})
	require.ErrorIs(t, err, chain.ErrUnsupportedAddressFormat,
		"Assemble accepted a plan whose account belongs to another family")
}

// A sponsored ingredient carries the action's recovery parity in vs and the
// installation authorization; its TxID is the HandleOps digest.
func TestAssembleSponsoredProducesAnIngredient(t *testing.T) {
	t.Parallel()

	priv := demoPrivateKey(t)
	acc := demoAccount(t)

	tx := sponsoredTransferIntent()

	payload, err := evm.EncodeIntent(tx)
	require.NoError(t, err)

	intent := chain.Intent{ChainGID: demoChainGID, Kind: evm.ActionTransfer.Kind(), Payload: payload}

	plan, err := evm.Prepare(acc, intent)
	require.NoError(t, err)
	require.Len(t, plan.Requests, 2)

	authSig, err := crypto.Sign(plan.Requests[0].Message, priv)
	require.NoError(t, err)

	actionSig, err := crypto.Sign(plan.Requests[1].Message, priv)
	require.NoError(t, err)

	sigs := []chain.Signature{
		{Index: 0, Value: derFrom(t, authSig)},
		{Index: 1, Value: derFrom(t, actionSig)},
	}

	out, err := (evm.Family{}).Assemble(intent, plan, sigs)
	require.NoError(t, err)
	require.Equal(t, chain.FormIngredient, out.Form)
	require.Equal(t, "0x"+hex.EncodeToString(plan.Requests[1].Message), out.TxID)

	ingredient, err := evm.DecodeIngredient(out.Raw)
	require.NoError(t, err)
	require.NotNil(t, ingredient.Action)
	require.NotNil(t, ingredient.Authorization)

	require.Equal(t, actionSig[64], ingredient.Action.VS[0]>>7,
		"vs's own top bit must equal the action signature's recovery parity")

	wantAddr, err := evm.DeriveAddress(acc)
	require.NoError(t, err)

	authority, err := ingredient.Authorization.Authority()
	require.NoError(t, err)
	require.Equal(t, wantAddr, authority,
		"the assembled installation tuple's own authority must recover the plan's account")
}

// TestAssembleSponsoredWithoutAuthorizationSignsOneRequest is
// TestAssembleSponsoredProducesAnIngredient's own equivalence class: an
// already-delegated account carries no authorization hint, and Assemble's
// own ingredient carries no Authorization at all.
func TestAssembleSponsoredWithoutAuthorizationSignsOneRequest(t *testing.T) {
	t.Parallel()

	priv := demoPrivateKey(t)
	acc := demoAccount(t)

	tx := sponsoredTransferIntent()
	tx.Payment.Sponsored.Authorization = nil

	payload, err := evm.EncodeIntent(tx)
	require.NoError(t, err)

	intent := chain.Intent{ChainGID: demoChainGID, Kind: evm.ActionTransfer.Kind(), Payload: payload}

	plan, err := evm.Prepare(acc, intent)
	require.NoError(t, err)
	require.Len(t, plan.Requests, 1)

	sig, err := crypto.Sign(plan.Requests[0].Message, priv)
	require.NoError(t, err)

	out, err := (evm.Family{}).Assemble(intent, plan, []chain.Signature{{Index: 0, Value: derFrom(t, sig)}})
	require.NoError(t, err)
	require.Equal(t, chain.FormIngredient, out.Form)

	ingredient, err := evm.DecodeIngredient(out.Raw)
	require.NoError(t, err)
	require.NotNil(t, ingredient.Action)
	require.Nil(t, ingredient.Authorization,
		"an already-delegated account's ingredient carries no authorization tuple")
}

// TestAssembleSponsoredRejectsAForeignIntent is
// TestAssembleRejectsAForeignIntent's own equivalence class for the
// sponsored path: a plan built for one sponsored intent must never be
// assembled against a different one, even though the signature is
// genuinely valid over the plan's own digest.
func TestAssembleSponsoredRejectsAForeignIntent(t *testing.T) {
	t.Parallel()

	priv := demoPrivateKey(t)
	acc := demoAccount(t)

	tx := sponsoredTransferIntent()
	tx.Payment.Sponsored.Authorization = nil

	payload, err := evm.EncodeIntent(tx)
	require.NoError(t, err)

	intentA := chain.Intent{ChainGID: demoChainGID, Kind: evm.ActionTransfer.Kind(), Payload: payload}

	plan, err := evm.Prepare(acc, intentA)
	require.NoError(t, err)

	sig, err := crypto.Sign(plan.Requests[0].Message, priv)
	require.NoError(t, err)

	foreign := tx
	foreign.Value = "2000000000000000" // a different transfer, therefore a different digest

	foreignPayload, err := evm.EncodeIntent(foreign)
	require.NoError(t, err)

	intentB := chain.Intent{ChainGID: demoChainGID, Kind: evm.ActionTransfer.Kind(), Payload: foreignPayload}

	out, err := (evm.Family{}).Assemble(intentB, plan, []chain.Signature{{Index: 0, Value: derFrom(t, sig)}})
	require.Error(t, err,
		"Assemble accepted a plan prepared for one sponsored intent when handed a different one: "+
			"got %+v for a signature that was never made over it", out)
	require.ErrorIs(t, err, chain.ErrPlanMismatch)
}
