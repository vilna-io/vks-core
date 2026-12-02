//nolint:testpackage // internal codec boundary is under test.
package tron

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/vilna-io/vks-core/chain"
)

func TestActionParamsRoundTrip(t *testing.T) {
	t.Parallel()
	ref := Reference{
		RefBlockBytes:    []byte{1, 2},
		RefBlockHash:     []byte{1, 2, 3, 4, 5, 6, 7, 8},
		TimestampUnixMs:  1,
		ExpirationUnixMs: 2,
	}
	cases := []chain.Params{
		TRC20TransferParams{Reference: ref, Token: "token", To: "to", Amount: "1", FeeLimit: 1},
		AccountCreateParams{Reference: ref, To: "to"},
		StakeParams{Reference: ref, Resource: ResourceEnergy, Amount: 1},
		DelegateResourceParams{Reference: ref, To: "to", Resource: ResourceBandwidth, Amount: 1},
		UndelegateResourceParams{Reference: ref, To: "to", Resource: ResourceEnergy, Amount: 1},
		UnstakeParams{Reference: ref, Resource: ResourceEnergy, Amount: 1},
		WithdrawUnstakedParams{Reference: ref},
	}
	goldens := []string{
		"0a0800000000000000010e74726332305f7472616e7366657205746f6b656e02746f0131080000000000000001020102080102030405060708080000000000000001080000000000000002",
		"070800000000000000010e6163636f756e745f63726561746502746f020102080102030405060708080000000000000001080000000000000002",
		"08080000000000000001057374616b6506656e65726779080000000000000001020102080102030405060708080000000000000001080000000000000002",
		"090800000000000000011164656c65676174655f7265736f7572636502746f0962616e647769647468080000000000000001020102080102030405060708080000000000000001080000000000000002",
		"0908000000000000000113756e64656c65676174655f7265736f7572636502746f06656e65726779080000000000000001020102080102030405060708080000000000000001080000000000000002",
		"0808000000000000000107756e7374616b6506656e65726779080000000000000001020102080102030405060708080000000000000001080000000000000002",
		"060800000000000000011177697468647261775f756e7374616b6564020102080102030405060708080000000000000001080000000000000002",
	}
	for idx, p := range cases {
		t.Run(string(p.Kind()), func(t *testing.T) {
			t.Parallel()
			payload, err := encodeActionParams(p)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(payload) != goldens[idx] {
				t.Fatal("canonical layout changed")
			}
			intent, err := NewIntent("tron:3448148188", p)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(intent.Payload, payload) {
				t.Fatal("NewIntent encoding differs")
			}
			recovered, err := DecodeParams(intent)
			if err != nil {
				t.Fatal(err)
			}
			if recovered.Family() != p.Family() || recovered.Kind() != p.Kind() {
				t.Fatal("wrong semantic identity")
			}
			deadline, ok := (Family{}).Deadline(intent, 999999)
			if !ok || deadline != 2 {
				t.Fatal("deadline depends on current time or loses expiration")
			}
			decoded, err := decodeActionParams(p.Kind(), payload)
			if err != nil {
				t.Fatal(err)
			}
			again, err := encodeActionParams(decoded)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(payload, again) {
				t.Fatal("payload changed")
			}
			if decoded.Form() != chain.FormTransaction {
				t.Fatal("wrong form")
			}
			_, err = decodeActionParams(p.Kind(), append(payload, 0))
			if !errors.Is(err, chain.ErrIntentInvalid) {
				t.Fatalf("trailer: %v", err)
			}
		})
	}
	payload, err := encodeActionParams(cases[2])
	if err != nil {
		t.Fatal(err)
	}
	_, err = decodeActionParams(ActionUnstake.Kind(), payload)
	if !errors.Is(err, chain.ErrIntentInvalid) {
		t.Fatalf("tag swap: %v", err)
	}
}

func TestActionParamsRejectInvalidShape(t *testing.T) {
	t.Parallel()
	ref := Reference{
		RefBlockBytes:    []byte{1, 2},
		RefBlockHash:     []byte{1, 2, 3, 4, 5, 6, 7, 8},
		TimestampUnixMs:  1,
		ExpirationUnixMs: 2,
	}
	invalid := make([]chain.Params, 0, 16)
	invalid = append(invalid, []chain.Params{
		StakeParams{Reference: ref, Resource: Resource("tron_power"), Amount: 1},
		StakeParams{Reference: ref, Resource: ResourceEnergy, Amount: 0},
		StakeParams{Reference: ref, Resource: ResourceEnergy, Amount: -1},
		TRC20TransferParams{Reference: ref, Token: "token", To: "to", Amount: "1", FeeLimit: 0},
		TRC20TransferParams{Reference: ref, Token: "token", To: "to", Amount: "1", FeeLimit: -1},
	}...)

	for _, amount := range []string{"0", "01", "+1", " 1", "1.0", "1e3", "115792089237316195423570985008687907853269984665640564039457584007913129639936"} {
		invalid = append(
			invalid,
			TRC20TransferParams{Reference: ref, Token: "token", To: "to", Amount: amount, FeeLimit: 1},
		)
	}
	for _, size := range []int{1, 3} {
		bad := ref
		bad.RefBlockBytes = make([]byte, size)
		invalid = append(invalid, WithdrawUnstakedParams{Reference: bad})
	}
	for _, size := range []int{7, 9} {
		bad := ref
		bad.RefBlockHash = make([]byte, size)
		invalid = append(invalid, WithdrawUnstakedParams{Reference: bad})
	}
	for _, p := range invalid {
		_, err := encodeActionParams(p)
		if !errors.Is(err, chain.ErrIntentInvalid) {
			t.Fatalf("accepted invalid %T: %v", p, err)
		}
	}
	for _, amount := range []string{"1", "115792089237316195423570985008687907853269984665640564039457584007913129639935"} {
		_, err := encodeActionParams(
			TRC20TransferParams{Reference: ref, Token: "token", To: "to", Amount: amount, FeeLimit: 1},
		)
		if err != nil {
			t.Fatal(err)
		}
	}
	payload, err := encodeActionParams(WithdrawUnstakedParams{Reference: ref})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{payload[:len(payload)-1], append([]byte{7}, payload[1:]...), append([]byte{6, 8, 0, 0, 0, 0, 0, 0, 0, 2}, payload[10:]...)} {
		_, err = decodeActionParams(ActionWithdrawUnstaked.Kind(), bad)
		if !errors.Is(err, chain.ErrIntentInvalid) {
			t.Fatalf("invalid wire: %v", err)
		}
	}
	decoded, err := decodeActionParams(ActionWithdrawUnstaked.Kind(), payload)
	if err != nil {
		t.Fatal(err)
	}
	owned, ok := decoded.(WithdrawUnstakedParams)
	if !ok {
		t.Fatal("wrong type")
	}
	owned.RefBlockBytes[0] = 99
	owned.RefBlockHash[0] = 99
	again, err := decodeActionParams(ActionWithdrawUnstaked.Kind(), payload)
	if err != nil {
		t.Fatal(err)
	}
	actual, ok := again.(WithdrawUnstakedParams)
	if !ok {
		t.Fatal("wrong type")
	}
	if actual.RefBlockBytes[0] != 1 || actual.RefBlockHash[0] != 1 {
		t.Fatal("aliased payload")
	}
}

func TestActionNativeAdmissionPreserved(t *testing.T) {
	t.Parallel()
	p := TransferParams{
		To:               "to",
		Amount:           0,
		RefBlockBytes:    []byte{1},
		RefBlockHash:     nil,
		TimestampUnixMs:  0,
		ExpirationUnixMs: 0,
	}
	i, err := NewIntent("tron:3448148188", p)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := EncodeIntent(TxIntent(p))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(expected, i.Payload) {
		t.Fatal("native encoding changed")
	}
	_, err = DecodeParams(i)
	if !errors.Is(err, chain.ErrIntentInvalid) {
		t.Fatalf("malformed native admitted by decoder: %v", err)
	}
	_, err = NewIntent("tron:unknown", p)
	if !errors.Is(err, chain.ErrChainGIDUnsupported) {
		t.Fatalf("network precedence: %v", err)
	}
}
