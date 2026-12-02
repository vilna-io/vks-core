package tron_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/tron"
)

// Direct Prepare calls must enforce network admission: Tron payloads carry
// no network identifier that could reject a mismatched wrapper later.
func TestPrepareRefusesAChainIDOutsideTheAccountNetworks(t *testing.T) {
	t.Parallel()

	payload, err := tron.EncodeIntent(demoIntent())
	require.NoError(t, err)

	intent := chain.Intent{
		ChainGID: "tron:1",
		Kind:     tron.ActionTransfer.Kind(),
		Payload:  payload,
	}

	_, prepErr := tron.Prepare(demoAccount(t), intent)
	require.ErrorIs(t, prepErr, chain.ErrChainGIDUnsupported,
		"Prepare rebuilt an intent for a chain id no Tron account admits")

	_, viewErr := (tron.Family{}).View(demoAccount(t), intent)
	require.ErrorIs(t, viewErr, chain.ErrChainGIDUnsupported,
		"View rendered a transfer for a chain id no Tron account admits")

	plan := chain.SigningPlan{
		Account: demoAccount(t),
		Requests: []chain.SigningRequest{{
			Index:   0,
			Message: make([]byte, 32),
			Label:   "transaction",
		}},
	}
	_, asmErr := (tron.Family{}).Assemble(intent, plan, []chain.Signature{{Index: 0}})
	require.ErrorIs(t, asmErr, chain.ErrChainGIDUnsupported,
		"Assemble rebuilt an intent for a chain id no Tron account admits")

	networks, ok := (tron.Family{}).Networks(protocol.AddressFormatTron)
	require.True(t, ok)
	require.False(t, networks.Contains("tron:1"),
		"test assumption violated: tron:1 has become an admitted chain id")
}

// accountIn builds a well-formed account of ANY declared format from the
// shared G key, the way every caller builds one: chain.NewAccount derives
// the suite from the format's own row in the protocol table, so the account
// is internally consistent -- format against suite against key -- whatever
// family it belongs to.
func accountIn(t *testing.T, format protocol.AddressFormat) chain.Account {
	t.Helper()

	acc, err := chain.NewAccount(format, mustDecodeHex(t, gPublicKeyHex))
	require.NoError(t, err, "building the G account for format %q", format)

	return acc
}

// A matching curve and suite do not authorize a foreign address format.
func TestPrepareRefusesAnAccountOfAnotherFamily(t *testing.T) {
	t.Parallel()

	payload, err := tron.EncodeIntent(demoIntent())
	require.NoError(t, err)

	intent := wireIntent(payload)

	cases := []struct {
		name string
		acc  chain.Account
	}{
		{
			name: "evm format, same ECDSA suite",
			acc:  accountIn(t, protocol.AddressFormatEVM),
		},
		{
			// chain.NewAccount derives the suite from the format's own row:
			// a p2wpkh account is internally consistent and still not Tron's.
			name: "p2wpkh format, matching ECDSA suite, other family",
			acc:  accountIn(t, protocol.AddressFormatP2WPKH),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, prepErr := tron.Prepare(tc.acc, intent)
			require.ErrorIs(t, prepErr, chain.ErrUnsupportedAddressFormat,
				"Prepare accepted an account of another family")

			_, viewErr := (tron.Family{}).View(tc.acc, intent)
			require.ErrorIs(t, viewErr, chain.ErrUnsupportedAddressFormat,
				"View accepted an account of another family")
		})
	}
}

// TestPrepareDerivesOwnerFromAccount catches an owner supplied by payload or
// a fixed owner: the same intent under two account keys must hash differently.
func TestPrepareDerivesOwnerFromAccount(t *testing.T) {
	t.Parallel()

	payload, err := tron.EncodeIntent(demoIntent())
	require.NoError(t, err)
	intent := wireIntent(payload)

	first, err := tron.Prepare(demoAccount(t), intent)
	require.NoError(t, err)

	secondAccount := chain.Account{
		Format:    protocol.AddressFormatTron,
		Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
		PublicKey: privateKeyForScalar(t, 2).PubKey().SerializeUncompressed(),
	}
	second, err := tron.Prepare(secondAccount, intent)
	require.NoError(t, err)

	require.False(t, bytes.Equal(first.Requests[0].Message, second.Requests[0].Message),
		"changing the account key did not change raw_data's owner-bound digest")
}

func TestPrepareRefusesExpirationBeyond24Hours(t *testing.T) {
	t.Parallel()

	intent := demoIntent()
	intent.ExpirationUnixMs = intent.TimestampUnixMs + (24*time.Hour + time.Millisecond).Milliseconds()
	payload, err := tron.EncodeIntent(intent)
	require.NoError(t, err)

	_, err = tron.Prepare(demoAccount(t), wireIntent(payload))
	require.Error(t, err)
	require.ErrorIs(t, err, tron.ErrExpirationInvalid)
}

// TestViewRefusesPastExpiration is the mutation sentinel for the lower
// expiration bound. Removing the non-increasing-window check must make it
// red.
func TestViewRefusesPastExpiration(t *testing.T) {
	t.Parallel()

	intent := demoIntent()
	intent.ExpirationUnixMs = intent.TimestampUnixMs - 1
	payload, err := tron.EncodeIntent(intent)
	require.NoError(t, err)

	_, err = (tron.Family{}).View(demoAccount(t), wireIntent(payload))
	require.Error(t, err)
	require.ErrorIs(t, err, tron.ErrExpirationInvalid)
}
