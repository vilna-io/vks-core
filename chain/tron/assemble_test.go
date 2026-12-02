package tron_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	decredsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/fbsobreira/gotron-sdk/pkg/proto/core"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
	"google.golang.org/protobuf/proto"

	"github.com/vilna-io/vks-core/chain/tron"
)

func privateKeyForScalar(t *testing.T, scalar byte) *decredsecp.PrivateKey {
	t.Helper()

	encoded := make([]byte, 32)
	encoded[len(encoded)-1] = scalar

	return decredsecp.PrivKeyFromBytes(encoded)
}

func signedDemoPlan(t *testing.T) (chain.Intent, chain.SigningPlan, []byte) {
	t.Helper()

	payload, err := tron.EncodeIntent(demoIntent())
	require.NoError(t, err)
	intent := wireIntent(payload)

	plan, err := tron.Prepare(demoAccount(t), intent)
	require.NoError(t, err)

	privateKey := privateKeyForScalar(t, 1)
	require.Equal(t, gPublicKeyHex, hex.EncodeToString(privateKey.PubKey().SerializeUncompressed()))

	sigDER := dcrecdsa.Sign(privateKey, plan.Requests[0].Message).Serialize()

	return intent, plan, sigDER
}

// TestAssembleProducesVerifiableTransaction independently decodes the output,
// hashes its raw_data and recovers the signer from r||s||v. Removing either
// transaction assembly or the recovery-byte correctness makes this fail.
func TestAssembleProducesVerifiableTransaction(t *testing.T) {
	t.Parallel()

	intent, plan, sigDER := signedDemoPlan(t)
	out, err := (tron.Family{}).Assemble(intent, plan, []chain.Signature{{Index: 0, Value: sigDER}})
	require.NoError(t, err)

	var tx core.Transaction

	err = proto.Unmarshal(out.Raw, &tx)
	require.NoError(t, err, "assembled bytes are not a Tron Transaction: %v", err)
	require.NotNil(t, tx.GetRawData())
	signatures := tx.GetSignature()
	require.Len(t, signatures, 1)
	require.Len(t, signatures[0], 65)
	require.LessOrEqual(t, signatures[0][64], byte(1))

	rawData, err := (proto.MarshalOptions{
		NoUnkeyedLiterals: struct{}{},
		AllowPartial:      false,
		Deterministic:     true,
		UseCachedSize:     false,
	}).Marshal(tx.GetRawData())
	require.NoError(t, err)
	digest := sha256.Sum256(rawData)
	require.Equal(t, hex.EncodeToString(digest[:]), out.TxID)
	require.Equal(t, plan.Requests[0].Message, digest[:])

	compact := append([]byte{27 + signatures[0][64]}, signatures[0][:64]...)
	recovered, compressed, err := dcrecdsa.RecoverCompact(compact, digest[:])
	require.NoError(t, err, "recovering account key from assembled signature: %v", err)
	require.False(t, compressed)
	require.Equal(t, plan.Account.PublicKey, recovered.SerializeUncompressed())

	recoveredAddress, err := tron.DeriveAddress(chain.Account{
		Format:    protocol.AddressFormatTron,
		Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
		PublicKey: recovered.SerializeUncompressed(),
	})
	require.NoError(t, err)
	wantAddress, err := tron.DeriveAddress(plan.Account)
	require.NoError(t, err)
	require.Equal(t, wantAddress, recoveredAddress)

	reencoded, err := (proto.MarshalOptions{
		NoUnkeyedLiterals: struct{}{},
		AllowPartial:      false,
		Deterministic:     true,
		UseCachedSize:     false,
	}).Marshal(&tx)
	require.NoError(t, err)
	require.True(t, bytes.Equal(out.Raw, reencoded), "full Transaction encoding is not deterministic")
}

// TestAssembleReportsTheTransactionForm pins chain.Assembled.Form: Tron has
// no ingredient form, so
// Assemble must always report chain.FormTransaction, matching what View and
// TransferParams.Form() already promise.
func TestAssembleReportsTheTransactionForm(t *testing.T) {
	t.Parallel()

	intent, plan, sigDER := signedDemoPlan(t)
	out, err := (tron.Family{}).Assemble(intent, plan, []chain.Signature{{Index: 0, Value: sigDER}})
	require.NoError(t, err)
	require.Equal(t, chain.FormTransaction, out.Form)
}

func TestAssembleRefusesWrongIntent(t *testing.T) {
	t.Parallel()

	_, plan, sigDER := signedDemoPlan(t)
	foreign := demoIntent()
	foreign.Amount++
	payload, err := tron.EncodeIntent(foreign)
	require.NoError(t, err)

	_, err = (tron.Family{}).Assemble(wireIntent(payload), plan,
		[]chain.Signature{{Index: 0, Value: sigDER}})
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrPlanMismatch)
}

func TestAssembleRefusesNoSignatures(t *testing.T) {
	t.Parallel()

	intent, plan, _ := signedDemoPlan(t)
	_, err := (tron.Family{}).Assemble(intent, plan, nil)
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrSignatureCountMismatch)
}

func TestAssembleRefusesTwoSignatures(t *testing.T) {
	t.Parallel()

	intent, plan, sigDER := signedDemoPlan(t)
	_, err := (tron.Family{}).Assemble(intent, plan, []chain.Signature{
		{Index: 0, Value: sigDER},
		{Index: 0, Value: sigDER},
	})
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrSignatureCountMismatch)
}

func TestAssembleRefusesWrongIndex(t *testing.T) {
	t.Parallel()

	intent, plan, sigDER := signedDemoPlan(t)
	_, err := (tron.Family{}).Assemble(intent, plan,
		[]chain.Signature{{Index: 7, Value: sigDER}})
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrSignatureIndexUnknown)
}

func TestAssembleRefusesForeignSignature(t *testing.T) {
	t.Parallel()

	intent, plan, _ := signedDemoPlan(t)
	foreignDER := dcrecdsa.Sign(privateKeyForScalar(t, 2), plan.Requests[0].Message).Serialize()

	_, err := (tron.Family{}).Assemble(intent, plan,
		[]chain.Signature{{Index: 0, Value: foreignDER}})
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrAssemblyFailed)
}

func TestAssembleRefusesMalformedPlan(t *testing.T) {
	t.Parallel()

	intent, plan, sigDER := signedDemoPlan(t)

	cases := map[string]struct {
		mutate func(*chain.SigningPlan)
		sigs   []chain.Signature
		want   error
	}{
		"no request": {
			mutate: func(plan *chain.SigningPlan) { plan.Requests = nil },
			sigs:   nil,
			want:   chain.ErrSignatureCountMismatch,
		},
		"two requests": {
			mutate: func(plan *chain.SigningPlan) { plan.Requests = append(plan.Requests, plan.Requests[0]) },
			sigs:   []chain.Signature{{Index: 0, Value: sigDER}, {Index: 0, Value: sigDER}},
			want:   chain.ErrSignatureCountMismatch,
		},
		"request index is not zero": {
			mutate: func(plan *chain.SigningPlan) { plan.Requests[0].Index = 7 },
			sigs:   []chain.Signature{{Index: 7, Value: sigDER}},
			want:   chain.ErrPlanMismatch,
		},
		"request message is not a digest": {
			mutate: func(plan *chain.SigningPlan) { plan.Requests[0].Message = []byte{0x01} },
			sigs:   []chain.Signature{{Index: 0, Value: sigDER}},
			want:   chain.ErrPlanMismatch,
		},
		// A plan carrying the digest Tron signs under Bitcoin's label was
		// not built by this package: the label routes the manager's audit
		// trail, so a mislabelled request is a plan mismatch even when its
		// bytes would verify.
		"request label is another family's": {
			mutate: func(plan *chain.SigningPlan) { plan.Requests[0].Label = "input 0" },
			sigs:   []chain.Signature{{Index: 0, Value: sigDER}},
			want:   chain.ErrPlanMismatch,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			candidate := plan
			candidate.Requests = append([]chain.SigningRequest(nil), plan.Requests...)
			tc.mutate(&candidate)

			_, err := (tron.Family{}).Assemble(intent, candidate, tc.sigs)
			require.Error(t, err)
			require.ErrorIs(t, err, tc.want)
			require.NotContains(t, err.Error(), "input 0",
				"a refusal must not echo the plan's own strings back")
		})
	}
}
