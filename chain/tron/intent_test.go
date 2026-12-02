package tron_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-core/chain/tron"
)

// demoIntent is the intent used across this file and view_test.go, so
// encoding tests and view tests speak about one payload rather than two
// random ones. Its recipient and ref-block values are the same fixture
// testdata/vectors/view.json pins; the timestamps describe a one-hour
// window, comfortably inside tron.MaxExpiration.
func demoIntent() tron.TxIntent {
	return tron.TxIntent{
		To:               "TYNYPqVYqj7Fv8CqV3AJZ4mmhNuAx7CxHe",
		Amount:           1_000_000, // 1 TRX
		RefBlockBytes:    []byte{0x12, 0x34},
		RefBlockHash:     []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
		TimestampUnixMs:  1757300000000,
		ExpirationUnixMs: 1757303600000,
	}
}

// TestEncodeDecodeRoundTrip pins all six TxIntent fields through the wire
// encoding. RefBlockBytes and RefBlockHash deserve the same round trip as
// the scalar fields even though they are slices: a decode that aliased or
// reordered either would produce a signature over one referenced block and
// a broadcast against another.
func TestEncodeDecodeRoundTrip(t *testing.T) {
	t.Parallel()

	payload, err := tron.EncodeIntent(demoIntent())
	require.NoError(t, err)

	got, err := tron.DecodeIntent(payload)
	require.NoError(t, err)
	require.Equal(t, demoIntent(), got)
}

// TestDecodeRefusesTrailingBytes catches a decoder that stops at the last
// field instead of requiring the payload to end there. A payload with a
// tail was not produced by EncodeIntent, and two spellings of one intent
// would mean two canonical hashes for one transaction.
func TestDecodeRefusesTrailingBytes(t *testing.T) {
	t.Parallel()

	payload, err := tron.EncodeIntent(demoIntent())
	require.NoError(t, err)

	_, err = tron.DecodeIntent(append(payload, 0x00))
	require.Error(t, err, "want error for a payload with trailing bytes, got nil")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestDecodeRefusesVersion2 re-encodes demoIntent field by field under a
// future wire version. Version 1 is the only spelling this decoder accepts:
// accepting a v2-shaped payload would let a hub hand over bytes this
// package's readers have never agreed to interpret.
func TestDecodeRefusesVersion2(t *testing.T) {
	t.Parallel()

	intent := demoIntent()
	payload := canonical.New().
		Uint64(2).
		String(intent.To).
		Uint64(intent.Amount).
		Bytes(intent.RefBlockBytes).
		Bytes(intent.RefBlockHash).
		Int64(intent.TimestampUnixMs).
		Int64(intent.ExpirationUnixMs).
		Finish()

	_, err := tron.DecodeIntent(payload)
	require.Error(t, err, "want error for wire version 2, got nil")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestDecodeRefusesShortRefBlock pins the two fixed-length byte fields:
// RefBlockBytes is exactly the referenced block's 2-byte height tail and
// RefBlockHash exactly its 8-byte hash tail, so any other length is a
// payload this package never wrote. Both directions are exercised for both
// fields: too short and too long.
func TestDecodeRefusesShortRefBlock(t *testing.T) {
	t.Parallel()

	cases := map[string]func(*tron.TxIntent){
		"ref block bytes one byte short": func(intent *tron.TxIntent) {
			intent.RefBlockBytes = []byte{0x12}
		},
		"ref block bytes one byte long": func(intent *tron.TxIntent) {
			intent.RefBlockBytes = []byte{0x12, 0x34, 0x56}
		},
		"ref block hash one byte short": func(intent *tron.TxIntent) {
			intent.RefBlockHash = []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
		},
		"ref block hash one byte long": func(intent *tron.TxIntent) {
			intent.RefBlockHash = []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09}
		},
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			intent := demoIntent()
			mutate(&intent)

			payload, err := tron.EncodeIntent(intent)
			require.NoError(t, err)

			_, err = tron.DecodeIntent(payload)
			require.Error(t, err, "want error for a mis-sized ref-block field, got nil")
			require.ErrorIs(t, err, chain.ErrIntentInvalid)
		})
	}
}
