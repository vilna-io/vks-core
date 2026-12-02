package tron_test

import (
	"testing"

	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/tron"
)

func TestActionSigningAdmission(t *testing.T) {
	t.Parallel()
	for _, tc := range actionOracles(t) {
		t.Run(string(tc.params.Kind()), func(t *testing.T) {
			t.Parallel()
			intent, err := tron.NewIntent(demoChainGID, tc.params)
			require.NoError(t, err)
			for _, mutate := range []func(*chain.Account){
				func(a *chain.Account) { a.Format = protocol.AddressFormatEVM },
				func(a *chain.Account) { a.PublicKey = []byte{4, 1} },
				func(a *chain.Account) { a.Suite = protocol.SuiteCBMPCSchnorrMPACv1 },
			} {
				account := demoAccount(t)
				mutate(&account)
				_, err = tron.Prepare(account, intent)
				require.Error(t, err)
				_, err = tron.View(account, intent)
				require.Error(t, err)
			}
			intent.ChainGID = "eip155:1"
			_, err = tron.Prepare(demoAccount(t), intent)
			require.ErrorIs(t, err, chain.ErrChainGIDUnsupported)
			_, err = tron.View(demoAccount(t), intent)
			require.ErrorIs(t, err, chain.ErrChainGIDUnsupported)
		})
	}
}

func TestAssembleRejectsChangedAction(t *testing.T) {
	t.Parallel()
	ref := tron.Reference{
		RefBlockBytes:    []byte{0x12, 0x34},
		RefBlockHash:     []byte{1, 2, 3, 4, 5, 6, 7, 8},
		TimestampUnixMs:  1700000000000,
		ExpirationUnixMs: 1700000060000,
	}
	original := tron.DelegateResourceParams{
		Reference: ref,
		To:        "TYNYPqVYqj7Fv8CqV3AJZ4mmhNuAx7CxHe",
		Resource:  tron.ResourceEnergy,
		Amount:    123,
	}
	intent, err := tron.NewIntent(demoChainGID, original)
	require.NoError(t, err)
	plan, err := tron.Prepare(demoAccount(t), intent)
	require.NoError(t, err)
	sig := dcrecdsa.Sign(privateKeyForScalar(t, 1), plan.Requests[0].Message).Serialize()
	for _, mutate := range []func(*tron.DelegateResourceParams){
		func(p *tron.DelegateResourceParams) { p.Amount++ },
		func(p *tron.DelegateResourceParams) { p.To = "TDt1LWeDbs6ymSN5Bo4mW72wrnwAU64Cme" },
		func(p *tron.DelegateResourceParams) { p.Resource = tron.ResourceBandwidth },
		func(p *tron.DelegateResourceParams) { p.RefBlockBytes = []byte{0, 1} },
		func(p *tron.DelegateResourceParams) { p.RefBlockHash = []byte{8, 7, 6, 5, 4, 3, 2, 1} },
		func(p *tron.DelegateResourceParams) { p.TimestampUnixMs++ },
		func(p *tron.DelegateResourceParams) { p.ExpirationUnixMs++ },
	} {
		changed := original
		mutate(&changed)
		swapped, err := tron.NewIntent(demoChainGID, changed)
		require.NoError(t, err)
		out, err := (tron.Family{}).Assemble(swapped, plan, []chain.Signature{{Index: 0, Value: sig}})
		require.ErrorIs(t, err, chain.ErrPlanMismatch)
		require.Empty(t, out.Raw)
	}
	swapped, err := tron.NewIntent(
		demoChainGID,
		tron.UndelegateResourceParams{
			Reference: ref,
			To:        original.To,
			Resource:  original.Resource,
			Amount:    original.Amount,
		},
	)
	require.NoError(t, err)
	_, err = (tron.Family{}).Assemble(swapped, plan, []chain.Signature{{Index: 0, Value: sig}})
	require.ErrorIs(t, err, chain.ErrPlanMismatch)
	plan.Account.PublicKey = privateKeyForScalar(t, 2).PubKey().SerializeUncompressed()
	_, err = (tron.Family{}).Assemble(intent, plan, []chain.Signature{{Index: 0, Value: sig}})
	require.ErrorIs(t, err, chain.ErrPlanMismatch)
	// Replacing the plan too cannot make a signature from the original owner valid.
	plan, err = tron.Prepare(plan.Account, intent)
	require.NoError(t, err)
	_, err = (tron.Family{}).Assemble(intent, plan, []chain.Signature{{Index: 0, Value: sig}})
	require.ErrorIs(t, err, chain.ErrAssemblyFailed)
}

func TestTRC20ChangedFeeLimit(t *testing.T) {
	t.Parallel()
	original, ok := actionOracles(t)[0].params.(tron.TRC20TransferParams)
	require.True(t, ok)
	intent, err := tron.NewIntent(demoChainGID, original)
	require.NoError(t, err)
	plan, err := tron.Prepare(demoAccount(t), intent)
	require.NoError(t, err)
	sig := dcrecdsa.Sign(privateKeyForScalar(t, 1), plan.Requests[0].Message).Serialize()
	for _, mutate := range []func(*tron.TRC20TransferParams){
		func(p *tron.TRC20TransferParams) { p.FeeLimit-- },
		func(p *tron.TRC20TransferParams) { p.Amount = "1" },
		func(p *tron.TRC20TransferParams) { p.Token = p.To },
	} {
		changed := original
		mutate(&changed)
		swapped, err := tron.NewIntent(demoChainGID, changed)
		require.NoError(t, err)
		_, err = (tron.Family{}).Assemble(swapped, plan, []chain.Signature{{Index: 0, Value: sig}})
		require.ErrorIs(t, err, chain.ErrPlanMismatch)
	}
}

func TestActionRefusesInvalidAddressAndTag(t *testing.T) {
	t.Parallel()
	for _, tc := range actionOracles(t) {
		intent, err := tron.NewIntent(demoChainGID, tc.params)
		require.NoError(t, err)
		// Rebind the external kind without changing signed internal action bytes.
		intent.Kind = tron.ActionAccountCreate.Kind()
		if tc.params.Kind() == intent.Kind {
			intent.Kind = tron.ActionStake.Kind()
		}
		_, err = tron.Prepare(demoAccount(t), intent)
		require.ErrorIs(t, err, chain.ErrIntentInvalid)
		_, err = tron.View(demoAccount(t), intent)
		require.ErrorIs(t, err, chain.ErrIntentInvalid)
	}
	for _, tc := range actionOracles(t) {
		var invalid chain.Params
		switch p := tc.params.(type) {
		case tron.TRC20TransferParams:
			p.Token = "bad-checksum"
			invalid = p
		case tron.AccountCreateParams:
			p.To = "bad-checksum"
			invalid = p
		case tron.DelegateResourceParams:
			p.To = "bad-checksum"
			invalid = p
		case tron.UndelegateResourceParams:
			p.To = "bad-checksum"
			invalid = p
		default:
			continue
		}
		intent, err := tron.NewIntent(demoChainGID, invalid)
		require.NoError(t, err)
		_, err = tron.Prepare(demoAccount(t), intent)
		require.ErrorIs(t, err, chain.ErrRecipientInvalid)
		_, err = tron.View(demoAccount(t), intent)
		require.ErrorIs(t, err, chain.ErrRecipientInvalid)
	}
}
