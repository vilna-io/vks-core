package tron_test

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/fbsobreira/gotron-sdk/pkg/proto/core"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
	"google.golang.org/protobuf/proto"

	"github.com/vilna-io/vks-core/chain/tron"
)

// demoChainGID is the CAIP-2 chain id the wire helpers below carry beside
// the payload: Nile, the testnet the demo signs on.
const demoChainGID = "tron:3448148188"

// demoAccount returns the account every View call in this file goes
// through: the well-formed G key on the ECDSA MPC suite the Tron format
// derives. Tests that check a refusal mutate one field of this.
func demoAccount(t *testing.T) chain.Account {
	t.Helper()

	return chain.Account{
		Format:    protocol.AddressFormatTron,
		Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
		PublicKey: mustDecodeHex(t, gPublicKeyHex),
	}
}

// wireIntent wraps an encoded payload into the chain.Intent the seam
// carries: the demo chain id, the one kind this package mints, and the
// payload bytes.
func wireIntent(payload []byte) chain.Intent {
	return chain.Intent{
		ChainGID: demoChainGID,
		Kind:     tron.ActionTransfer.Kind(),
		Payload:  payload,
	}
}

// txVector is the subset of tron.TxIntent testdata/vectors/view.json
// records, in JSON's own field names. It mirrors TxIntent rather than
// reusing it directly, the way every vector reader in this module does: the
// vector's own field names (the _hex suffixes) are not the wire's.
type txVector struct {
	To               string `json:"to"`
	Amount           uint64 `json:"amount"`
	RefBlockBytesHex string `json:"ref_block_bytes_hex"`
	RefBlockHashHex  string `json:"ref_block_hash_hex"`
	TimestampUnixMs  int64  `json:"timestamp_unix_ms"`
	ExpirationUnixMs int64  `json:"expiration_unix_ms"`
}

func (v txVector) txIntent(t *testing.T) tron.TxIntent {
	t.Helper()

	refBlockBytes := mustDecodeHex(t, v.RefBlockBytesHex)
	refBlockHash := mustDecodeHex(t, v.RefBlockHashHex)

	return tron.TxIntent{
		To:               v.To,
		Amount:           v.Amount,
		RefBlockBytes:    refBlockBytes,
		RefBlockHash:     refBlockHash,
		TimestampUnixMs:  v.TimestampUnixMs,
		ExpirationUnixMs: v.ExpirationUnixMs,
	}
}

// viewBody mirrors the tron member of the signer contract's
// TransactionView union (TronTransactionView, contract 0.6.0) -- the JSON
// shape tron.View's Body renders. chain.View.Body is deliberately opaque
// bytes, so this file defines its own mirror to decode into, the way
// txVector mirrors TxIntent.
type nativeActionBody struct {
	Kind     string `json:"kind"`
	To       string `json:"to"`
	Amount   string `json:"amount"`
	FeeLimit string `json:"fee_limit"`
}
type viewBody struct {
	Family           string           `json:"family"`
	Network          string           `json:"network"`
	ExpirationUnixMs int64            `json:"expiration_unix_ms"`
	RefBlockBytes    string           `json:"ref_block_bytes"`
	RefBlockHash     string           `json:"ref_block_hash"`
	TimestampUnixMs  int64            `json:"timestamp_unix_ms"`
	Action           nativeActionBody `json:"action"`
}

// viewVectorFile mirrors testdata/vectors/view.json's shape.
type viewVectorFile struct {
	Note     string   `json:"note"`
	Tx       txVector `json:"tx"`
	ChainGID string   `json:"chain_gid"`
	Body     viewBody `json:"body"`
}

// TestViewMatchesTheVector reads testdata/vectors/view.json and checks that
// View renders exactly the recorded family, to, amount, fee_limit,
// expiration_unix_ms and network for the recorded transaction. Without this
// test the vector file is a comment nobody checks, not a check.
func TestViewMatchesTheVector(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("testdata/vectors/view.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file viewVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)

	payload, err := tron.EncodeIntent(file.Tx.txIntent(t))
	require.NoError(t, err)

	intent := chain.Intent{
		ChainGID: file.ChainGID,
		Kind:     tron.ActionTransfer.Kind(),
		Payload:  payload,
	}

	view, err := (tron.Family{}).View(demoAccount(t), intent)
	require.NoError(t, err)

	require.Equal(t, tron.ActionTransfer.Kind(), view.Kind)
	require.Equal(t, chain.FormTransaction, view.Form)

	var body viewBody

	err = json.Unmarshal(view.Body, &body)
	require.NoError(t, err, "View's body is not valid JSON: %v", err)

	require.Equal(t, file.Body, body)
	expectedBody, err := json.Marshal(file.Body)
	require.NoError(t, err)
	require.JSONEq(t, string(expectedBody), string(view.Body))
}

// Displayed digests must equal the plan that will actually be signed.
func TestViewDigestsEqualThePlan(t *testing.T) {
	t.Parallel()

	payload, err := tron.EncodeIntent(demoIntent())
	require.NoError(t, err)

	intent := wireIntent(payload)
	acc := demoAccount(t)

	plan, err := tron.Prepare(acc, intent)
	require.NoError(t, err)

	view, err := (tron.Family{}).View(acc, intent)
	require.NoError(t, err)

	require.Len(t, view.Digests, len(plan.Requests))

	for i, request := range plan.Requests {
		require.True(t, bytes.Equal(view.Digests[i], request.Message),
			"digest %d does not match the plan's request %d message", i, request.Index)
	}
}

// TestViewRefusesAKindOutsideTransfer refuses a kind outside the closed action table.
func TestViewRefusesAKindOutsideTransfer(t *testing.T) {
	t.Parallel()

	_, err := (tron.Family{}).View(demoAccount(t), chain.Intent{
		ChainGID: demoChainGID,
		Kind:     protocol.IntentKind("nonce_init"),
		Payload:  []byte("not a valid TxIntent payload"),
	})
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrKindUnsupported)
}

// TestViewRefusesUndecodablePayload catches a View that renders a
// transaction from bytes the decoder never agreed to interpret.
func TestViewRefusesUndecodablePayload(t *testing.T) {
	t.Parallel()

	_, err := (tron.Family{}).View(demoAccount(t), wireIntent([]byte{0xde, 0xad}))
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestViewRefusesZeroAmount pins the positive-amount rule at the view
// layer: a zero-sun transfer is not a transfer, and a manager must never be
// asked to approve one.
func TestViewRefusesZeroAmount(t *testing.T) {
	t.Parallel()

	in := demoIntent()
	in.Amount = 0

	payload, err := tron.EncodeIntent(in)
	require.NoError(t, err)

	_, err = (tron.Family{}).View(demoAccount(t), wireIntent(payload))
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestViewRefusesAmountBeyondInt64 pins the upper amount bound: an amount
// at or above 2^63 does not fit the signed arithmetic the deadline and
// expiry computations use downstream, and no real TRX supply reaches it --
// accepting one would spend a real signing ceremony on a transaction every
// node refuses.
func TestViewRefusesAmountBeyondInt64(t *testing.T) {
	t.Parallel()

	in := demoIntent()
	in.Amount = math.MaxInt64 + 1

	payload, err := tron.EncodeIntent(in)
	require.NoError(t, err)

	_, err = (tron.Family{}).View(demoAccount(t), wireIntent(payload))
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestViewRefusesNonIncreasingExpiration pins the window's lower edge:
// expiration_unix_ms not past timestamp_unix_ms is a transaction already
// dead at birth, and java-tron would drop it on arrival.
func TestViewRefusesNonIncreasingExpiration(t *testing.T) {
	t.Parallel()

	in := demoIntent()
	in.ExpirationUnixMs = in.TimestampUnixMs

	payload, err := tron.EncodeIntent(in)
	require.NoError(t, err)

	_, err = (tron.Family{}).View(demoAccount(t), wireIntent(payload))
	require.Error(t, err)
	require.ErrorIs(t, err, tron.ErrExpirationInvalid)
}

// TestViewRefusesWindowBeyond24Hours pins the window's upper edge at
// MaxExpiration, java-tron's own bound, with both boundary cases: a window
// of exactly 24 hours must pass -- the widest window a node accepts -- and
// one millisecond past it must be refused. Without the exact-threshold
// case, a ">=" implementation would pass just as easily as the ">" one this
// package uses.
func TestViewRefusesWindowBeyond24Hours(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		window    time.Duration
		wantValid bool
	}{
		"exactly 24 hours passes": {window: 24 * time.Hour, wantValid: true},
		"one ms past 24 hours":    {window: 24*time.Hour + time.Millisecond, wantValid: false},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			in := demoIntent()
			in.ExpirationUnixMs = in.TimestampUnixMs + tc.window.Milliseconds()

			payload, err := tron.EncodeIntent(in)
			require.NoError(t, err)

			_, err = (tron.Family{}).View(demoAccount(t), wireIntent(payload))
			if tc.wantValid {
				require.NoError(t, err, "View refused a window of %s: %v", tc.window, err)
			} else {
				require.Error(t, err, "View accepted a window of %s", tc.window)
				require.ErrorIs(t, err, tron.ErrExpirationInvalid)
			}
		})
	}
}

// TestViewRefusesMisSizedRefBlock pins the ref-block shape at the view
// layer: three bytes is neither the referenced block's 2-byte height tail
// nor anything else this wire format defines.
func TestViewRefusesMisSizedRefBlock(t *testing.T) {
	t.Parallel()

	in := demoIntent()
	in.RefBlockBytes = []byte{0x12, 0x34, 0x56}

	payload, err := tron.EncodeIntent(in)
	require.NoError(t, err)

	_, err = (tron.Family{}).View(demoAccount(t), wireIntent(payload))
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestViewRefusesRecipientOnAnotherLedger pins the recipient check with a
// string that is a valid address somewhere else: the Bitcoin genesis
// block's address decodes cleanly under Base58Check but carries a version
// byte no Tron node would credit. A parser that accepted it would show the
// manager a transfer whose funds can only ever arrive at a key nobody holds
// on this chain.
func TestViewRefusesRecipientOnAnotherLedger(t *testing.T) {
	t.Parallel()

	in := demoIntent()
	in.To = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"

	payload, err := tron.EncodeIntent(in)
	require.NoError(t, err)

	_, err = (tron.Family{}).View(demoAccount(t), wireIntent(payload))
	require.Error(t, err)
	require.ErrorIs(t, err, chain.ErrRecipientInvalid)
}

// TestViewRejectsWrongSuite pins the account check View shares with the
// signing path: a Schnorr-suite account sits on the same secp256k1 curve
// but can never produce the ECDSA signature Tron's transaction needs, so
// showing its manager a preview would mean a signature ceremony that fails
// after approval.
func TestViewRejectsWrongSuite(t *testing.T) {
	t.Parallel()

	payload, err := tron.EncodeIntent(demoIntent())
	require.NoError(t, err)

	cases := map[string]protocol.Suite{
		"same curve, wrong suite (Schnorr)": protocol.SuiteCBMPCSchnorrMPACv1,
		"foreign curve (EdDSA)":             protocol.SuiteCBMPCEddsaMPACv1,
	}

	for name, suite := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			acc := chain.Account{
				Format:    protocol.AddressFormatTron,
				Suite:     suite,
				PublicKey: mustDecodeHex(t, gPublicKeyHex),
			}
			_, err := (tron.Family{}).View(acc, wireIntent(payload))
			require.Error(t, err,
				"View accepted an account of suite %q", suite)
			require.ErrorIs(t, err, chain.ErrSuiteMismatch)
		})
	}
}

// TestViewRejectsBadPublicKey is TestViewRejectsWrongSuite's companion: a
// suite on the right curve but a malformed key must also be refused before
// any field is rendered.
func TestViewRejectsBadPublicKey(t *testing.T) {
	t.Parallel()

	payload, err := tron.EncodeIntent(demoIntent())
	require.NoError(t, err)

	acc := chain.Account{
		Format:    protocol.AddressFormatTron,
		Suite:     protocol.SuiteCBMPCEcdsaMPACv1,
		PublicKey: make([]byte, 33),
	}
	_, err = (tron.Family{}).View(acc, wireIntent(payload))
	require.Error(t, err,
		"View accepted a malformed public key")
	require.ErrorIs(t, err, chain.ErrPublicKeyMalformed)
}

// TestViewFeeLimitEqualsTheRawData holds the manager's view and the bytes a
// signature actually answers to one fee limit. View renders fee_limit from
// a constant instead of unmarshalling the protobuf a TransferContract
// wraps, which is cheap and correct only while the constant it reads is the
// one buildRaw writes -- so this test reads the value back off the encoded
// raw_data rather than off the constant, and a non-zero fee limit
// introduced at one site alone fails here.
//
// The vector test beside it pins the view against a recorded file; that
// file would happily record a fee_limit the raw_data never carried. This is
// the other question.
func TestViewFeeLimitEqualsTheRawData(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("testdata/vectors/view.json")
	require.NoError(t, err)

	var file viewVectorFile

	require.NoError(t, json.Unmarshal(raw, &file))

	intent := file.Tx.txIntent(t)

	payload, err := tron.EncodeIntent(intent)
	require.NoError(t, err)

	acc := demoAccount(t)

	view, err := (tron.Family{}).View(acc, chain.Intent{
		ChainGID: file.ChainGID,
		Kind:     tron.ActionTransfer.Kind(),
		Payload:  payload,
	})
	require.NoError(t, err)

	var body viewBody

	require.NoError(t, json.Unmarshal(view.Body, &body))

	// The same raw_data buildRaw produces on the signing path, taken back
	// off its own encoded bytes: the owner is the account's derived address
	// in its 21-byte form, which is what Prepare derives from the key.
	address, err := (tron.Family{}).DeriveAddress(acc)
	require.NoError(t, err)

	owner, err := tron.AddressBytes(address)
	require.NoError(t, err)

	to, err := tron.AddressBytes(intent.To)
	require.NoError(t, err)

	built, err := tron.BuildRawForTest(owner, to, intent)
	require.NoError(t, err)

	encoded, err := proto.Marshal(built)
	require.NoError(t, err)

	var decoded core.TransactionRaw

	require.NoError(t, proto.Unmarshal(encoded, &decoded))

	require.Equal(t, strconv.FormatInt(decoded.GetFeeLimit(), 10), body.Action.FeeLimit,
		"the view's fee_limit and the signed raw_data's FeeLimit must be one value")
}
