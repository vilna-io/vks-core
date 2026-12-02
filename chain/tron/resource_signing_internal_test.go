//nolint:testpackage // forge structurally encoded hostile payloads through the unchecked field encoder.
package tron

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

func TestActionSigningRejectsHostileStaticFields(t *testing.T) {
	t.Parallel()
	key, err := hex.DecodeString("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
		"483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
	require.NoError(t, err)
	account := chain.Account{Format: protocol.AddressFormatTron, Suite: protocol.SuiteCBMPCEcdsaMPACv1, PublicKey: key}
	ref := Reference{
		RefBlockBytes:    []byte{1, 2},
		RefBlockHash:     []byte{1, 2, 3, 4, 5, 6, 7, 8},
		TimestampUnixMs:  1,
		ExpirationUnixMs: 2,
	}
	const to = "TYNYPqVYqj7Fv8CqV3AJZ4mmhNuAx7CxHe"
	type staticCase struct {
		name   string
		params chain.Params
	}
	cases := make([]staticCase, 0, 12)
	cases = append(cases, []staticCase{
		{"stake zero", StakeParams{Reference: ref, Resource: ResourceEnergy, Amount: 0}},
		{"delegate negative", DelegateResourceParams{Reference: ref, To: to, Resource: ResourceEnergy, Amount: -1}},
		{"undelegate zero", UndelegateResourceParams{Reference: ref, To: to, Resource: ResourceBandwidth, Amount: 0}},
		{"unstake negative", UnstakeParams{Reference: ref, Resource: ResourceEnergy, Amount: -1}},
		{"resource unsupported", StakeParams{Reference: ref, Resource: Resource("tron_power"), Amount: 1}},
		{"token fee zero", TRC20TransferParams{Reference: ref, Token: to, To: to, Amount: "1", FeeLimit: 0}},
		{"token uint256 overflow", TRC20TransferParams{Reference: ref, Token: to, To: to,
			Amount: "115792089237316195423570985008687907853269984665640564039457584007913129639936", FeeLimit: 1}},
		{"call value negative", ContractCallParams{Reference: ref, To: to, Value: -1, FeeLimit: 1}},
		{"call fee zero", ContractCallParams{Reference: ref, To: to, Value: 0, FeeLimit: 0}},
		{"call target invalid", ContractCallParams{Reference: ref, To: "", Value: 0, FeeLimit: 1}},
	}...)
	for _, mutate := range []func(*Reference){
		func(r *Reference) { r.RefBlockBytes = []byte{1} },
		func(r *Reference) { r.RefBlockHash = []byte{1} },
		func(r *Reference) { r.TimestampUnixMs = -1 },
		func(r *Reference) { r.ExpirationUnixMs = r.TimestampUnixMs },
		func(r *Reference) { r.ExpirationUnixMs = r.TimestampUnixMs + maxExpirationMs + 1 },
	} {
		bad := ref
		mutate(&bad)
		cases = append(cases, staticCase{"invalid reference", WithdrawUnstakedParams{Reference: bad}})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Bypass NewIntent and its static validation, as an untrusted stored payload can.
			payload, err := encodeActionFields(tc.params)
			require.NoError(t, err)
			intent := chain.Intent{ChainGID: "tron:3448148188", Kind: tc.params.Kind(), Payload: payload}
			_, err = Prepare(account, intent)
			require.ErrorIs(t, err, chain.ErrIntentInvalid)
			_, err = View(account, intent)
			require.ErrorIs(t, err, chain.ErrIntentInvalid)
		})
	}
}
