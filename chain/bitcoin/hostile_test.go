package bitcoin_test

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/bitcoin"
)

// ownP2SHP2WPKHScriptHex is the account key's own P2SH-P2WPKH scriptPubKey:
// hash160 of the P2WPKH witness program, pinned by the address vectors. It
// is the OTHER SegWit form of the same key the view vector's account
// derives.
const ownP2SHP2WPKHScriptHex = "a914bcfeb728b584253d5f3f70bcb780e9ef218a68f487"

func TestHostileInputAmountSignatureFailsAgainstRealPrevout(t *testing.T) {
	t.Parallel()

	account := gAccount(t, protocol.AddressFormatP2WPKHTestnet)
	vector := loadViewVector(t)
	inputs := inputsFromVector(vector)
	inputs[0].Amount = 100 // hostile hub understates the real 150000-sat prevout

	txIntent := bitcoin.TxIntent{
		Inputs: inputs,
		To:     vector.To,
		Amount: 200000,
		Change: 49000,
	}
	payload, err := bitcoin.EncodeIntent(txIntent)
	require.NoError(t, err)
	intent := chain.Intent{
		ChainGID: vector.ChainGID,
		Kind:     bitcoin.ActionTransfer.Kind(),
		Payload:  payload,
	}

	plan, err := bitcoin.Prepare(account, intent)
	require.NoError(t, err)
	assembled, err := bitcoin.Assemble(intent, plan, signBitcoinPlan(t, plan))
	require.NoError(t, err)

	tx := deserializeBitcoinTx(t, assembled.Raw)
	fetcher := txscript.NewMultiPrevOutFetcher(nil)
	for idx, input := range inputs {
		amount := input.Amount
		if idx == 0 {
			amount = 150000
		}

		fetcher.AddPrevOut(tx.TxIn[idx].PreviousOutPoint, &wire.TxOut{
			Value:    int64(amount),
			PkScript: input.ScriptPubKey,
		})
	}

	sigHashes := txscript.NewTxSigHashes(tx, fetcher)
	engine, err := txscript.NewEngine(
		inputs[0].ScriptPubKey,
		tx,
		0,
		txscript.StandardVerifyFlags,
		nil,
		sigHashes,
		150000,
		fetcher,
	)
	require.NoError(t, err)
	require.Error(t, engine.Execute(),
		"a signature committing to 100 sat verified against the real 150000-sat prevout")
}

func TestPrepareRefusesForeignInputBeforeProducingDigests(t *testing.T) {
	t.Parallel()

	vector := loadViewVector(t)
	inputs := inputsFromVector(vector)
	inputs[0].ScriptPubKey = mustDecodeHex("0014ffffffffffffffffffffffffffffffffffffffff")
	payload, err := bitcoin.EncodeIntent(bitcoin.TxIntent{
		Inputs: inputs,
		To:     vector.To,
		Amount: vector.Amount,
		Change: vector.Change,
	})
	require.NoError(t, err)

	plan, err := bitcoin.Prepare(gAccount(t, protocol.AddressFormatP2WPKHTestnet), chain.Intent{
		ChainGID: vector.ChainGID,
		Kind:     bitcoin.ActionTransfer.Kind(),
		Payload:  payload,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrInputForeign)
	require.Empty(t, plan.Requests,
		"Prepare returned signing requests after finding a foreign input")
}

// Different SegWit scripts from the same key are not interchangeable ownership.
// The control case admits the same input under its matching account format.
func TestPrepareRefusesAnInputOfTheOtherSegWitFormOfTheSameKey(t *testing.T) {
	t.Parallel()

	vector := loadViewVector(t)

	build := func(t *testing.T, inputs []bitcoin.Input) chain.Intent {
		t.Helper()

		payload, err := bitcoin.EncodeIntent(bitcoin.TxIntent{
			Inputs: inputs,
			To:     vector.To,
			Amount: vector.Amount,
			Change: vector.Change,
		})
		require.NoError(t, err)

		return chain.Intent{
			ChainGID: vector.ChainGID,
			Kind:     bitcoin.ActionTransfer.Kind(),
			Payload:  payload,
		}
	}

	t.Run("p2sh input against a p2wpkh-testnet account", func(t *testing.T) {
		t.Parallel()

		inputs := inputsFromVector(vector)
		for i := range inputs {
			inputs[i].ScriptPubKey = mustDecodeHex(ownP2SHP2WPKHScriptHex)
		}

		intent := build(t, inputs)

		_, viewErr := (bitcoin.Family{}).View(gAccount(t, protocol.AddressFormatP2WPKHTestnet), intent)
		require.ErrorIs(t, viewErr, chain.ErrInputForeign,
			"a manager must not be shown a preview signing an input the account does not own")

		plan, prepErr := bitcoin.Prepare(gAccount(t, protocol.AddressFormatP2WPKHTestnet), intent)
		require.ErrorIs(t, prepErr, chain.ErrInputForeign)
		require.Empty(t, plan.Requests,
			"Prepare produced digests for an input of the other SegWit form of the same key")
	})

	t.Run("the same inputs are the p2sh-testnet account's own", func(t *testing.T) {
		t.Parallel()

		inputs := inputsFromVector(vector)
		for i := range inputs {
			inputs[i].ScriptPubKey = mustDecodeHex(ownP2SHP2WPKHScriptHex)
		}

		plan, prepErr := bitcoin.Prepare(gAccount(t, protocol.AddressFormatP2SHTestnet), build(t, inputs))
		require.NoError(t, prepErr)
		require.Len(t, plan.Requests, len(inputs))
	})
}

func TestPrepareAllowsTransferToAccountAddress(t *testing.T) {
	t.Parallel()

	account := gAccount(t, protocol.AddressFormatP2WPKHTestnet)
	vector := loadViewVector(t)
	wantAddress, err := bitcoin.DeriveAddress(account)
	require.NoError(t, err)

	txIntent := bitcoin.TxIntent{
		Inputs: inputsFromVector(vector),
		To:     wantAddress,
		Amount: vector.Amount,
		Change: vector.Change,
	}
	payload, err := bitcoin.EncodeIntent(txIntent)
	require.NoError(t, err)
	intent := chain.Intent{
		ChainGID: vector.ChainGID,
		Kind:     bitcoin.ActionTransfer.Kind(),
		Payload:  payload,
	}

	plan, err := bitcoin.Prepare(account, intent)
	require.NoError(t, err)
	assembled, err := bitcoin.Assemble(intent, plan, signBitcoinPlan(t, plan))
	require.NoError(t, err)
	require.NotEmpty(t, assembled.Raw)
}

func TestPrepareRefusesAmountsOutsideWireRange(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		mutate func(*bitcoin.TxIntent)
	}{
		{
			name: "input amount cannot become a negative prevout",
			mutate: func(intent *bitcoin.TxIntent) {
				intent.Inputs[0].Amount = uint64(math.MaxInt64) + 2
				intent.Amount = uint64(math.MaxInt64) + 1
				intent.Change = 0
			},
		},
		{
			name: "recipient amount cannot become a negative output",
			mutate: func(intent *bitcoin.TxIntent) {
				intent.Inputs[0].Amount = uint64(math.MaxInt64)
				intent.Amount = uint64(math.MaxInt64) + 1
				intent.Change = 0
			},
		},
		{
			name: "change amount cannot become a negative output",
			mutate: func(intent *bitcoin.TxIntent) {
				intent.Inputs[0].Amount = uint64(math.MaxInt64)
				intent.Amount = 1000
				intent.Change = uint64(math.MaxInt64) + 1
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			vector := loadViewVector(t)
			txIntent := bitcoin.TxIntent{
				Inputs: inputsFromVector(vector),
				To:     vector.To,
				Amount: vector.Amount,
				Change: vector.Change,
			}
			tc.mutate(&txIntent)

			payload, err := bitcoin.EncodeIntent(txIntent)
			require.NoError(t, err)

			_, err = bitcoin.Prepare(gAccount(t, protocol.AddressFormatP2WPKHTestnet), chain.Intent{
				ChainGID: vector.ChainGID,
				Kind:     bitcoin.ActionTransfer.Kind(),
				Payload:  payload,
			})
			require.Error(t, err)
			require.ErrorIs(t, err, chain.ErrIntentInvalid)
		})
	}
}

// TestHostileRefusesDuplicateOutpointsBeforeDigest pins the distinctness
// invariant on the input list: one outpoint may appear once. The same
// outpoint listed twice -- or with its txid respelled in uppercase hex,
// which chainhash.Decode accepts -- inflates the input total, double-counts
// the fee and produces two signing requests for one spend, so the refusal
// must come from the shared admission pass: View renders nothing and
// Prepare produces no digest. The fourth case respells the txid AND changes
// the amount, proving the duplicate check keys on the outpoint alone and
// not on the input's other fields.
func TestHostileRefusesDuplicateOutpointsBeforeDigest(t *testing.T) {
	t.Parallel()

	account := gAccount(t, protocol.AddressFormatP2WPKHTestnet)

	cases := []struct {
		name    string
		respell func([]bitcoin.Input)
	}{
		{
			name:    "same outpoint listed twice",
			respell: func(inputs []bitcoin.Input) { inputs[1] = inputs[0] },
		},
		{
			name: "same txid in upper- and lowercase hex",
			respell: func(inputs []bitcoin.Input) {
				inputs[1] = inputs[0]
				inputs[1].TxID = strings.ToUpper(inputs[1].TxID)
			},
		},
		{
			name: "lowercase txid against an uppercase first spelling",
			respell: func(inputs []bitcoin.Input) {
				inputs[1] = inputs[0]
				inputs[0].TxID = strings.ToUpper(inputs[0].TxID)
			},
		},
		{
			name: "same outpoint with a different amount",
			respell: func(inputs []bitcoin.Input) {
				inputs[1] = inputs[0]
				inputs[1].Amount++
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			vector := loadViewVector(t)
			inputs := inputsFromVector(vector)
			tc.respell(inputs)

			// Amounts are the vector's halves: 300000 in, 200000 + 98000
			// out, fee 2000 -- the duplicate outpoint is the only defect.
			payload, err := bitcoin.EncodeIntent(bitcoin.TxIntent{
				Inputs: inputs,
				To:     vector.To,
				Amount: 200000,
				Change: 98000,
			})
			require.NoError(t, err)

			intent := chain.Intent{
				ChainGID: vector.ChainGID,
				Kind:     bitcoin.ActionTransfer.Kind(),
				Payload:  payload,
			}

			_, viewErr := (bitcoin.Family{}).View(account, intent)
			require.ErrorIs(t, viewErr, chain.ErrIntentInvalid)

			plan, prepErr := bitcoin.Prepare(account, intent)
			require.ErrorIs(t, prepErr, chain.ErrIntentInvalid)
			require.Empty(t, plan.Requests,
				"Prepare produced signing requests for an intent spending one outpoint twice")
		})
	}
}

// TestAssembleRefusesDuplicateOutpointsThroughSharedAdmission pins that
// Assemble admits intents through the same rebuildIntent as View and
// Prepare: a duplicate outpoint is refused as intent-invalid before any
// plan comparison, signature verification or script engine work, not late
// as an assembly failure.
func TestAssembleRefusesDuplicateOutpointsThroughSharedAdmission(t *testing.T) {
	t.Parallel()

	account := gAccount(t, protocol.AddressFormatP2WPKHTestnet)
	vector := loadViewVector(t)
	inputs := inputsFromVector(vector)
	inputs[1] = inputs[0]

	payload, err := bitcoin.EncodeIntent(bitcoin.TxIntent{
		Inputs: inputs,
		To:     vector.To,
		Amount: 200000,
		Change: 98000,
	})
	require.NoError(t, err)

	_, err = bitcoin.Assemble(chain.Intent{
		ChainGID: vector.ChainGID,
		Kind:     bitcoin.ActionTransfer.Kind(),
		Payload:  payload,
	}, chain.SigningPlan{Account: account}, nil)
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestHostileRefusalsDoNotEchoPayloadStrings pins the rule that no refusal
// repeats a payload string back: the recipient address and the input txids
// are chosen by whoever built the intent, and an untrusted hub is one of
// those builders. Each case below is provoked by a marked string, and the
// marker must appear in no error the family produces -- an index, a length
// and a network name are what locate the defect.
func TestHostileRefusalsDoNotEchoPayloadStrings(t *testing.T) {
	t.Parallel()

	const marker = "vks-payload-marker"

	account := gAccount(t, protocol.AddressFormatP2WPKHTestnet)
	vector := loadViewVector(t)
	txIDLen := len(inputsFromVector(vector)[0].TxID)

	cases := []struct {
		name      string
		forbidden string
		mutate    func(*bitcoin.TxIntent)
	}{
		{
			name:      "recipient address does not decode",
			forbidden: marker,
			mutate:    func(intent *bitcoin.TxIntent) { intent.To = "tb1q" + marker },
		},
		{
			// Bech32, not base58: a mainnet base58 address is refused by
			// DecodeAddress itself ("unknown address type") and never
			// reaches IsForNet. A mainnet bech32 address decodes under
			// testnet parameters and is caught by IsForNet alone -- the
			// check whose own comment says paying past it burns the money.
			name:      "recipient address belongs to the other network",
			forbidden: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
			mutate: func(intent *bitcoin.TxIntent) {
				intent.To = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" // mainnet P2WPKH
			},
		},
		{
			// A fixed error prevents parser diagnostics from exposing key bytes.
			name:      "recipient is a bare public key",
			forbidden: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
			mutate: func(intent *bitcoin.TxIntent) {
				intent.To = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
			},
		},
		{
			name:      "txid is not 64 characters",
			forbidden: marker,
			mutate:    func(intent *bitcoin.TxIntent) { intent.Inputs[0].TxID = marker },
		},
		{
			name:      "txid is 64 characters of non-hex",
			forbidden: marker,
			mutate: func(intent *bitcoin.TxIntent) {
				intent.Inputs[0].TxID = marker + strings.Repeat("z", txIDLen-len(marker))
			},
		},
		{
			name:      "one outpoint spent twice",
			forbidden: inputsFromVector(vector)[0].TxID,
			mutate:    func(intent *bitcoin.TxIntent) { intent.Inputs[1] = intent.Inputs[0] },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			txIntent := bitcoin.TxIntent{
				Inputs: inputsFromVector(vector),
				To:     vector.To,
				Amount: 200000,
				Change: 98000,
			}
			tc.mutate(&txIntent)

			payload, err := bitcoin.EncodeIntent(txIntent)
			require.NoError(t, err)

			intent := chain.Intent{
				ChainGID: vector.ChainGID,
				Kind:     bitcoin.ActionTransfer.Kind(),
				Payload:  payload,
			}

			_, viewErr := (bitcoin.Family{}).View(account, intent)
			require.Error(t, viewErr)
			require.NotContains(t, viewErr.Error(), tc.forbidden,
				"View echoed a payload string back into its refusal")

			_, prepErr := bitcoin.Prepare(account, intent)
			require.Error(t, prepErr)
			require.NotContains(t, prepErr.Error(), tc.forbidden,
				"Prepare echoed a payload string back into its refusal")
		})
	}
}

// TestHostileFeeBelowRelayMinimumIsRefused pins the relay-fee floor at its
// boundary. The vector's transfer is 209 vB, so 209 sat is exactly one
// satoshi per vbyte and is signed; 208 sat is not, and neither is the one
// satoshi that used to pass Fee's zero check and render to the manager as
// "0.0 sat/vB" -- a ceremony spent on a transaction no default node
// relays. Both sides are here because a floor tested from one side only
// says nothing about where it sits.
func TestHostileFeeBelowRelayMinimumIsRefused(t *testing.T) {
	t.Parallel()

	// The vector's inputs total 400000 sat over 209 vB; change stays at the
	// vector's 98000, so the recipient amount alone moves the fee.
	const (
		sumIn     = 400000
		changeSat = 98000
		vsize     = 209
	)

	account := gAccount(t, protocol.AddressFormatP2WPKHTestnet)
	vector := loadViewVector(t)

	cases := []struct {
		name   string
		feeSat uint64
		signed bool
	}{
		{name: "one satoshi", feeSat: 1, signed: false},
		{name: "one satoshi below the floor", feeSat: vsize - 1, signed: false},
		{name: "exactly one sat per vbyte", feeSat: vsize, signed: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			payload, err := bitcoin.EncodeIntent(bitcoin.TxIntent{
				Inputs: inputsFromVector(vector),
				To:     vector.To,
				Amount: sumIn - changeSat - tc.feeSat,
				Change: changeSat,
			})
			require.NoError(t, err)

			intent := chain.Intent{
				ChainGID: vector.ChainGID,
				Kind:     bitcoin.ActionTransfer.Kind(),
				Payload:  payload,
			}

			view, viewErr := (bitcoin.Family{}).View(account, intent)
			plan, prepErr := bitcoin.Prepare(account, intent)

			if tc.signed {
				require.NoError(t, viewErr)
				require.NoError(t, prepErr)
				require.NotEmpty(t, view.Body)
				require.Len(t, plan.Requests, len(vector.Inputs))

				return
			}

			require.ErrorIs(t, viewErr, bitcoin.ErrFeeInvalid)
			require.ErrorIs(t, prepErr, bitcoin.ErrFeeInvalid)
			require.Empty(t, plan.Requests,
				"Prepare produced signing requests for a transaction below the relay fee")
		})
	}
}

// TestHostileInputCountIsBounded pins the ceremony bound: one input is one
// MPC signing round with the quorum, so the input list of an untrusted
// payload is a bill the signers pay. The boundary is exercised from both
// sides -- the largest accepted list produces its digests, one more input
// is refused before any of them is computed.
func TestHostileInputCountIsBounded(t *testing.T) {
	t.Parallel()

	// maxInputs of chain/bitcoin, restated: the test is what pins it.
	const maxInputs = 500

	account := gAccount(t, protocol.AddressFormatP2WPKHTestnet)
	vector := loadViewVector(t)
	ownScript := mustDecodeHex(vector.Inputs[0].ScriptPubKeyHex)

	buildIntent := func(count int) chain.Intent {
		inputs := make([]bitcoin.Input, count)
		for i := range inputs {
			inputs[i] = bitcoin.Input{
				TxID:         fmt.Sprintf("%064x", i+1),
				Vout:         0,
				Amount:       10000,
				ScriptPubKey: ownScript,
			}
		}

		// 10000 sat per input in, 90 % of it out: the fee is far above the
		// relay floor for any size this list reaches, so the input count is
		// the only thing under test.
		payload, err := bitcoin.EncodeIntent(bitcoin.TxIntent{
			Inputs: inputs,
			To:     vector.To,
			Amount: uint64(count) * 9000,
			Change: 0,
		})
		require.NoError(t, err)

		return chain.Intent{
			ChainGID: vector.ChainGID,
			Kind:     bitcoin.ActionTransfer.Kind(),
			Payload:  payload,
		}
	}

	t.Run("at the bound", func(t *testing.T) {
		t.Parallel()

		plan, err := bitcoin.Prepare(account, buildIntent(maxInputs))
		require.NoError(t, err)
		require.Len(t, plan.Requests, maxInputs)
	})

	t.Run("one input past the bound", func(t *testing.T) {
		t.Parallel()

		intent := buildIntent(maxInputs + 1)

		_, viewErr := (bitcoin.Family{}).View(account, intent)
		require.ErrorIs(t, viewErr, chain.ErrIntentInvalid)

		plan, prepErr := bitcoin.Prepare(account, intent)
		require.ErrorIs(t, prepErr, chain.ErrIntentInvalid)
		require.Empty(t, plan.Requests,
			"Prepare produced signing requests for an unbounded input list")
	})
}

// vectorIntent is the view vector's own transfer as a chain.Intent: the
// testnet4 chain id the vector records, the vector's inputs, recipient and
// amounts. Every input's scriptPubKey is the vector account's own P2WPKH
// script -- which is the point of the tests below: that script is
// byte-identical for the same key on mainnet, so nothing but the network
// admission can tell the two worlds apart.
func vectorIntent(t *testing.T, v viewVector, chainGID string) chain.Intent {
	t.Helper()

	payload, err := bitcoin.EncodeIntent(bitcoin.TxIntent{
		Inputs: inputsFromVector(v),
		To:     v.To,
		Amount: v.Amount,
		Change: v.Change,
	})
	require.NoError(t, err)

	return chain.Intent{ChainGID: chainGID, Kind: bitcoin.ActionTransfer.Kind(), Payload: payload}
}

// Byte-identical input scripts do not authorize crossing the account's network.
// Direct Prepare calls must enforce admission without relying on Set.Resolve.
func TestPrepareRefusesATestnetIntentOnAMainnetAccount(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)
	intent := vectorIntent(t, v, v.ChainGID)

	acc := gAccount(t, protocol.AddressFormatP2WPKH)

	plan, prepErr := bitcoin.Prepare(acc, intent)
	require.ErrorIs(t, prepErr, chain.ErrChainGIDUnsupported,
		"Prepare signed a testnet4 intent for a mainnet-format account")
	require.Empty(t, plan.Requests,
		"Prepare produced signing requests before refusing the account's network")

	_, viewErr := (bitcoin.Family{}).View(acc, intent)
	require.ErrorIs(t, viewErr, chain.ErrChainGIDUnsupported,
		"View rendered a testnet4 transfer for a mainnet-format account")

	_, asmErr := bitcoin.Assemble(intent, chain.SigningPlan{Account: acc}, nil)
	require.ErrorIs(t, asmErr, chain.ErrChainGIDUnsupported,
		"Assemble rebuilt a testnet4 intent for a mainnet-format account")
}

// Network admission must precede recipient validation for a mismatched account.
func TestPrepareRefusesAMainnetIntentOnATestnetAccount(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)
	intent := vectorIntent(t, v, "bip122:000000000019d6689c085ae165831e93")

	acc := gAccount(t, protocol.AddressFormatP2WPKHTestnet)

	_, prepErr := bitcoin.Prepare(acc, intent)
	require.ErrorIs(t, prepErr, chain.ErrChainGIDUnsupported,
		"Prepare admitted a mainnet chain id for a testnet-format account")

	_, viewErr := (bitcoin.Family{}).View(acc, intent)
	require.ErrorIs(t, viewErr, chain.ErrChainGIDUnsupported,
		"View rendered a mainnet transfer for a testnet-format account")
}

// Internal key/suite consistency does not make an unserved address format valid.
func TestPrepareRefusesAnAccountOfAnotherFamily(t *testing.T) {
	t.Parallel()

	v := loadViewVector(t)
	intent := vectorIntent(t, v, v.ChainGID)

	cases := []struct {
		name string
		acc  chain.Account
	}{
		{
			name: "tron format, same ECDSA suite",
			acc: chain.Account{
				Format:    protocol.AddressFormatTron,
				Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
				PublicKey: mustDecodeHex(gPublicKeyHex),
			},
		},
		{
			name: "evm format, same ECDSA suite",
			acc: chain.Account{
				Format:    protocol.AddressFormatEVM,
				Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
				PublicKey: mustDecodeHex(gPublicKeyHex),
			},
		},
		{
			// chain.NewAccount derives the suite from the format's own row,
			// so this account is internally consistent: Schnorr suite,
			// well-formed key -- and still not this family's.
			name: "p2tr format, matching Schnorr suite, other family table",
			acc:  gAccount(t, protocol.AddressFormatP2TR),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, prepErr := bitcoin.Prepare(tc.acc, intent)
			require.ErrorIs(t, prepErr, chain.ErrUnsupportedAddressFormat,
				"Prepare accepted an account of another family")

			_, viewErr := (bitcoin.Family{}).View(tc.acc, intent)
			require.ErrorIs(t, viewErr, chain.ErrUnsupportedAddressFormat,
				"View accepted an account of another family")
		})
	}
}
