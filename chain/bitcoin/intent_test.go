package bitcoin_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-core/chain/bitcoin"
)

func intentFixture() bitcoin.TxIntent {
	return bitcoin.TxIntent{
		Inputs: []bitcoin.Input{
			{
				TxID:   "8f907925d2ebe48765103e6845c06f1f1bb4f11335e59719cf0450d0d35d9b4a",
				Vout:   0,
				Amount: 150000,
				ScriptPubKey: mustDecodeHex(
					"0014751e76e8199196d454941c45d1b3a323f1433bd6"),
			},
			{
				TxID:   "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456",
				Vout:   1,
				Amount: 250000,
				ScriptPubKey: mustDecodeHex(
					"0014751e76e8199196d454941c45d1b3a323f1433bd6"),
			},
		},
		To:     "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
		Amount: 300000,
		Change: 98000,
	}
}

func TestEncodeIntentRoundTripWithChange(t *testing.T) {
	t.Parallel()

	want := intentFixture()

	payload, err := bitcoin.EncodeIntent(want)
	require.NoError(t, err)

	got, err := bitcoin.DecodeIntent(payload)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestEncodeIntentRoundTripWithoutChange(t *testing.T) {
	t.Parallel()

	want := intentFixture()
	want.Change = 0

	payload, err := bitcoin.EncodeIntent(want)
	require.NoError(t, err)

	got, err := bitcoin.DecodeIntent(payload)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestDecodeIntentRejectsTrailingBytes(t *testing.T) {
	t.Parallel()

	payload, err := bitcoin.EncodeIntent(intentFixture())
	require.NoError(t, err)

	_, err = bitcoin.DecodeIntent(append(payload, 0x00))
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestDecodeIntentRejectsUnknownVersion re-encodes the fixture field by
// field under a future wire version 2 -- the way a hub moving to a new
// version would produce its bytes -- rather than corrupting an unrelated
// byte of a v1 payload, which would only prove something about that byte.
// Version 1 is the only spelling this decoder accepts, and the refusal
// must name the version it saw: a v2-shaped payload decoded as v1 would
// hand this package bytes its readers have never agreed to interpret.
func TestDecodeIntentRejectsUnknownVersion(t *testing.T) {
	t.Parallel()

	fixture := intentFixture()

	payload := canonical.New().
		Uint64(2).
		Repeated(len(fixture.Inputs), func(i int, sub *canonical.Encoder) {
			sub.Nested(canonical.New().
				String(fixture.Inputs[i].TxID).
				Uint64(uint64(fixture.Inputs[i].Vout)).
				Uint64(fixture.Inputs[i].Amount).
				Bytes(fixture.Inputs[i].ScriptPubKey).
				Finish())
		}).
		String(fixture.To).
		Uint64(fixture.Amount).
		Uint64(fixture.Change).
		Finish()

	_, err := bitcoin.DecodeIntent(payload)
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
	require.ErrorContains(t, err, "version 2", "the refusal must name the version it saw")
}

func TestDecodeIntentAcceptsEmptyInputListAsShape(t *testing.T) {
	t.Parallel()

	want := intentFixture()
	want.Inputs = nil

	payload, err := bitcoin.EncodeIntent(want)
	require.NoError(t, err)

	got, err := bitcoin.DecodeIntent(payload)
	require.NoError(t, err)
	require.Empty(t, got.Inputs)
	require.Equal(t, want.To, got.To)

	// The empty list is accepted as a decoding shape only. Nothing may act
	// on it -- rebuildIntent's own test covers that refusal.
	_, feeErr := bitcoin.Fee(got)
	require.True(t, feeErr == nil || errors.Is(feeErr, bitcoin.ErrFeeInvalid),
		"Fee on a shape-valid intent must not panic")
}

func TestEncodeIntentIsDeterministic(t *testing.T) {
	t.Parallel()

	a, err := bitcoin.EncodeIntent(intentFixture())
	require.NoError(t, err)

	b, err := bitcoin.EncodeIntent(intentFixture())
	require.NoError(t, err)

	require.True(t, bytes.Equal(a, b))
}
