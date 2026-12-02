package evm_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-core/chain/evm"
)

// ingredientActionFixture returns a well-formed ActionSignature: low-S vs
// (top bit clear, parity 0), the shape every real assembly produces. The
// UserOps bytes are an arbitrary fixture -- this file tests the codec, not
// HandleOps' own byte layout (handleops_test.go's job).
func ingredientActionFixture() evm.ActionSignature {
	return evm.ActionSignature{
		UserOps:       []byte("fixture-user-ops"),
		DelegateNonce: 3,
		R:             [32]byte{0x01, 0x02, 0x03},
		VS:            [32]byte{0x00, 0x04, 0x05}, // top bit clear: parity 0, low-S
	}
}

// ingredientAuthorizationFixture returns a well-formed AuthorizationTuple,
// the same shape buildAuthorizationTuple's revocation form produces once
// signed.
func ingredientAuthorizationFixture() evm.AuthorizationTuple {
	return evm.AuthorizationTuple{
		ChainID:  11155111,
		Delegate: "0xa34E1E389097409aA65Ff374Af50B402E4A8F5C3",
		Nonce:    2,
		YParity:  1,
		R:        [32]byte{0x0a, 0x0b},
		S:        [32]byte{0x0c, 0x0d},
	}
}

// TestIngredientRoundTripsWithBothParts is a sponsored payment's own
// installation shape: an action signature riding alongside a fresh
// authorization tuple.
func TestIngredientRoundTripsWithBothParts(t *testing.T) {
	t.Parallel()

	action := ingredientActionFixture()
	auth := ingredientAuthorizationFixture()
	want := evm.Ingredient{Action: &action, Authorization: &auth}

	got, err := evm.DecodeIngredient(evm.EncodeIngredient(want))
	require.NoError(t, err)
	require.Equal(t, want, got)
}

// TestIngredientRoundTripsActionOnly is a sponsored payment whose account
// is already delegated: no authorization hint rides with it.
func TestIngredientRoundTripsActionOnly(t *testing.T) {
	t.Parallel()

	action := ingredientActionFixture()
	want := evm.Ingredient{Action: &action, Authorization: nil}

	got, err := evm.DecodeIngredient(evm.EncodeIngredient(want))
	require.NoError(t, err)
	require.Equal(t, want, got)
}

// TestIngredientRoundTripsAuthorizationOnly is a pure revocation's own
// ingredient (Action.Delegation): only the tuple, no action signature at
// all.
func TestIngredientRoundTripsAuthorizationOnly(t *testing.T) {
	t.Parallel()

	auth := ingredientAuthorizationFixture()
	want := evm.Ingredient{Action: nil, Authorization: &auth}

	got, err := evm.DecodeIngredient(evm.EncodeIngredient(want))
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestDecodeIngredientRejectsTrailingBytes(t *testing.T) {
	t.Parallel()

	action := ingredientActionFixture()
	raw := evm.EncodeIngredient(evm.Ingredient{Action: &action})
	raw = append(raw, 0x00)

	_, err := evm.DecodeIngredient(raw)
	require.Error(t, err,
		"DecodeIngredient accepted trailing bytes after a well-formed ingredient")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// An ingredient must contain an action signature or an authorization tuple.
func TestDecodeIngredientRejectsAnEmptyIngredient(t *testing.T) {
	t.Parallel()

	raw := evm.EncodeIngredient(evm.Ingredient{Action: nil, Authorization: nil})

	_, err := evm.DecodeIngredient(raw)
	require.Error(t, err,
		"DecodeIngredient accepted an ingredient carrying neither part")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestDecodeIngredientRejectsAnUnsupportedVersion pins the v0 rule: version
// 1 is the only one this codec ever reads. Built by hand with the
// canonical package directly (the same idiom intent_test.go's own
// TestDecodeIntentRejectsUnknownVersion uses) rather than by mutating
// EncodeIngredient's output, since a version field's own byte offset inside
// the encoding is not something a test should have to know.
func TestDecodeIngredientRejectsAnUnsupportedVersion(t *testing.T) {
	t.Parallel()

	action := ingredientActionFixture()

	raw := canonical.New().
		Uint64(999).
		Uint64(1).
		Bytes(action.UserOps).
		Uint64(action.DelegateNonce).
		Bytes(action.R[:]).
		Bytes(action.VS[:]).
		Uint64(0).
		Finish()

	_, err := evm.DecodeIngredient(raw)
	require.Error(t, err,
		"DecodeIngredient accepted an ingredient claiming a version other than 1")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// TestDecodeIngredientRejectsHighSInVS is its own equivalence class from
// every other refusal here: a vs whose low 255 bits exceed half the
// secp256k1 group order is a high-S value this codec must never carry
// in the packed compact form.
func TestDecodeIngredientRejectsHighSInVS(t *testing.T) {
	t.Parallel()

	action := ingredientActionFixture()
	// The maximum possible value of the low 255 bits: 2^255 - 1, well past
	// half the secp256k1 order (which is itself just under 2^255).
	action.VS = [32]byte{
		0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	}

	raw := evm.EncodeIngredient(evm.Ingredient{Action: &action})

	_, err := evm.DecodeIngredient(raw)
	require.Error(t, err,
		"DecodeIngredient accepted a high-S value in vs's own low 255 bits")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// Recovery parity must be either 0 or 1.
func TestDecodeIngredientRejectsAnInvalidYParity(t *testing.T) {
	t.Parallel()

	auth := ingredientAuthorizationFixture()
	auth.YParity = 2

	raw := evm.EncodeIngredient(evm.Ingredient{Authorization: &auth})

	_, err := evm.DecodeIngredient(raw)
	require.Error(t, err,
		"DecodeIngredient accepted an authorization tuple with y_parity outside {0, 1}")
	require.ErrorIs(t, err, chain.ErrIntentInvalid)
}

// rawActionR and rawActionVS build a raw, otherwise complete and
// well-formed ingredient (an action signature alone, no authorization
// tuple), with r or vs (respectively) forced to componentLen bytes instead
// of the schema's fixed 32 -- a shape EncodeIngredient itself can never
// produce (its own R and VS fields are [32]byte arrays), but a hostile
// hub's wire bytes carry no such promise. Built with the canonical package
// directly, one field at a time, in exactly decodeActionSignatureFields'
// own read order. Every field after the one under test is left well-formed
// on purpose: a helper that stopped short there would let a decode failure
// caused by a missing trailing field masquerade as detection of the length
// check under test -- for componentLen 33, the array conversion does not
// panic and does not error, so a well-formed remainder is what lets
// mutating the check away surface as DecodeIngredient wrongly returning
// success, rather than as an unrelated "read past the declared field
// count".
func rawActionR(componentLen int) []byte {
	return canonical.New().
		Uint64(ingredientVersionForTests).
		Uint64(1). // has_action
		Bytes([]byte("fixture-user-ops")).
		Uint64(3).                                            // delegate_nonce
		Bytes(make([]byte, componentLen)).                    // r: forced length
		Bytes(make([]byte, signatureComponentBytesForTests)). // vs: well-formed, low-S (all zero)
		Uint64(0).                                            // has_authorization
		Finish()
}

func rawActionVS(componentLen int) []byte {
	return canonical.New().
		Uint64(ingredientVersionForTests).
		Uint64(1). // has_action
		Bytes([]byte("fixture-user-ops")).
		Uint64(3).                                            // delegate_nonce
		Bytes(make([]byte, signatureComponentBytesForTests)). // r: well-formed
		Bytes(make([]byte, componentLen)).                    // vs: forced length
		Uint64(0).                                            // has_authorization
		Finish()
}

// rawAuthR and rawAuthS are rawActionR/rawActionVS's own authorization
// counterparts, over decodeIngredientAuthorizationFields' own read order
// (chain_id, delegate, nonce, y_parity, r, s) -- the same discipline of
// leaving every field but the one under test well-formed. has_action is 0
// throughout: the component under test is on the authorization side only,
// so no action signature rides with it.
func rawAuthR(componentLen int) []byte {
	return canonical.New().
		Uint64(ingredientVersionForTests).
		Uint64(0). // has_action
		Uint64(1). // has_authorization
		Uint64(11155111).
		String("0xa34E1E389097409aA65Ff374Af50B402E4A8F5C3").
		Uint64(2).                                            // nonce
		Uint64(1).                                            // y_parity: well-formed
		Bytes(make([]byte, componentLen)).                    // r: forced length
		Bytes(make([]byte, signatureComponentBytesForTests)). // s: well-formed
		Finish()
}

func rawAuthS(componentLen int) []byte {
	return canonical.New().
		Uint64(ingredientVersionForTests).
		Uint64(0). // has_action
		Uint64(1). // has_authorization
		Uint64(11155111).
		String("0xa34E1E389097409aA65Ff374Af50B402E4A8F5C3").
		Uint64(2).                                            // nonce
		Uint64(1).                                            // y_parity
		Bytes(make([]byte, signatureComponentBytesForTests)). // r: well-formed
		Bytes(make([]byte, componentLen)).                    // s: forced length
		Finish()
}

// signatureComponentBytesForTests restates ingredient.go's own unexported
// signatureComponentBytes (32), the same reason ingredientVersionForTests
// restates ingredientVersion.
const signatureComponentBytesForTests = 32

// ingredientVersionForTests restates ingredient.go's own unexported
// ingredientVersion (1): this file builds raw ingredients by hand in
// several tests already (TestDecodeIngredientRejectsAnUnsupportedVersion),
// each restating the literal rather than reaching across the package
// boundary for it.
const ingredientVersionForTests = 1

// TestDecodeIngredientRefusesAMalformedSignatureComponent closes finding 3
// of the final adversarial review (chain/evm/ingredient.go:134-145):
// decodeSignatureComponent's length check is what stands between a hostile
// ingredient's r/vs/r/s fields and the fixed-size array conversion beneath
// it, and no test before this one supplied any of the four components a
// length other than exactly 32 bytes. 0 and 31 bytes are short enough to
// panic that conversion if the check were ever gone; 33 bytes would not
// panic but would silently truncate to the wrong 32-byte value, admitting a
// second wire encoding for the same signature. Every case must be refused
// with chain.ErrIntentInvalid, and none may ever panic.
func TestDecodeIngredientRefusesAMalformedSignatureComponent(t *testing.T) {
	t.Parallel()

	builders := map[string]func(int) []byte{
		"action.r":        rawActionR,
		"action.vs":       rawActionVS,
		"authorization.r": rawAuthR,
		"authorization.s": rawAuthS,
	}

	for component, build := range builders {
		for _, componentLen := range []int{0, 31, 33} {
			name := fmt.Sprintf("%s/%d bytes", component, componentLen)
			raw := build(componentLen)

			t.Run(name, func(t *testing.T) {
				t.Parallel()

				var err error
				require.NotPanics(t, func() {
					_, err = evm.DecodeIngredient(raw)
				}, "DecodeIngredient must never panic on a hostile signature component")

				require.Error(t, err, "DecodeIngredient accepted a signature component of the wrong length")
				require.ErrorIs(t, err, chain.ErrIntentInvalid)
			})
		}
	}
}

// rawInvalidHasAction and rawInvalidHasAuthorization build a raw,
// otherwise complete and well-formed ingredient whose has_action or
// has_authorization presence flag (respectively) carries flag instead of 0
// or 1. The remainder is left fully well-formed on purpose, the same
// reason rawActionR's own doc comment gives: a helper that stopped right
// after the bad flag would let "read past the declared field count" -- the
// error a permissive default produces when it tries to read fields that
// were never written -- masquerade as detection of the flag check itself.
// With the flag valid data actually present, a default case that started
// treating flag as "fields follow" (rather than refusing it) would decode
// the whole ingredient successfully, which is what proves the check under
// test is the one holding the door shut.
func rawInvalidHasAction(flag uint64) []byte {
	return canonical.New().
		Uint64(ingredientVersionForTests).
		Uint64(flag). // has_action: invalid
		Bytes([]byte("fixture-user-ops")).
		Uint64(3).                                            // delegate_nonce
		Bytes(make([]byte, signatureComponentBytesForTests)). // r
		Bytes(make([]byte, signatureComponentBytesForTests)). // vs
		Uint64(0).                                            // has_authorization
		Finish()
}

func rawInvalidHasAuthorization(flag uint64) []byte {
	return canonical.New().
		Uint64(ingredientVersionForTests).
		Uint64(0).    // has_action
		Uint64(flag). // has_authorization: invalid
		Uint64(11155111).
		String("0xa34E1E389097409aA65Ff374Af50B402E4A8F5C3").
		Uint64(2).                                            // nonce
		Uint64(1).                                            // y_parity
		Bytes(make([]byte, signatureComponentBytesForTests)). // r
		Bytes(make([]byte, signatureComponentBytesForTests)). // s
		Finish()
}

// TestDecodeIngredientRefusesAnInvalidPresenceFlag closes finding 3's own
// second gap: has_action and has_authorization are each read as a uint64
// and switched on 0/1, and no test before this one supplied either flag a
// value outside that pair. 2 and 255 are two distinct equivalence classes
// from each other only in that one still fits a single byte and the other
// does not -- both must fall through the same default refusal.
func TestDecodeIngredientRefusesAnInvalidPresenceFlag(t *testing.T) {
	t.Parallel()

	cases := map[string][]byte{
		"has_action=2":          rawInvalidHasAction(2),
		"has_action=255":        rawInvalidHasAction(255),
		"has_authorization=2":   rawInvalidHasAuthorization(2),
		"has_authorization=255": rawInvalidHasAuthorization(255),
	}

	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var err error
			require.NotPanics(t, func() {
				_, err = evm.DecodeIngredient(raw)
			}, "DecodeIngredient must never panic on an invalid presence flag")

			require.Error(t, err, "DecodeIngredient accepted a presence flag outside {0, 1}")
			require.ErrorIs(t, err, chain.ErrIntentInvalid)
		})
	}
}
