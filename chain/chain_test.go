package chain_test

import (
	"crypto/ed25519"
	crand "crypto/rand"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"
)

// fakeBitcoin exists only to prove the interface admits the family that
// strains it hardest: one signing request per input, two address formats on
// two suites, mainnet and testnet under one namespace. If this stops
// compiling, Bitcoin can no longer be added -- design sections 10.1 and 10.3.
type fakeBitcoin struct{ inputs int }

func (fakeBitcoin) ID() protocol.Family { return protocol.FamilyBitcoin }

// Actions answers with the one kind this fake accepts: enough for
// TestFakeFamilySatisfiesTheSeam to show the interface is wired, without
// pretending to be a real family's catalogue.
func (fakeBitcoin) Actions() []protocol.IntentKind {
	return []protocol.IntentKind{protocol.IntentKind("transfer")}
}

// Networks is where mainnet and testnet part company: the two formats differ
// in the address they derive AND in the chain they may be used on, and only
// this method can say the second half.
//
// Membership tests are if-chains, not a switch over protocol.AddressFormat:
// a switch would have to name all thirteen declared formats (exhaustive) to
// fall through to the same refusal the rest deserve.
func (fakeBitcoin) Networks(a protocol.AddressFormat) (chain.NetworkSet, bool) {
	if a == protocol.AddressFormatP2WPKH || a == protocol.AddressFormatP2WPKHTestnet {
		return chain.NetworkSet{
			Namespace:  "bip122",
			References: []string{"000000000019d6689c085ae165831e93"},
		}, true
	}

	if a == protocol.AddressFormatP2TR || a == protocol.AddressFormatP2TRTestnet {
		return chain.NetworkSet{
			Namespace:  "bip122",
			References: []string{"000000000933ea01ad0ee984209779ba"},
		}, true
	}

	return chain.NetworkSet{}, false
}

// DeriveAddress takes no format argument any more: the account carries it.
func (fakeBitcoin) DeriveAddress(acc chain.Account) (string, error) {
	if acc.Format == protocol.AddressFormatP2WPKH || acc.Format == protocol.AddressFormatP2WPKHTestnet {
		return "bc1qfake", nil
	}

	if acc.Format == protocol.AddressFormatP2TR || acc.Format == protocol.AddressFormatP2TRTestnet {
		return "bc1pfake", nil
	}

	return "", chain.ErrUnsupportedAddressFormat
}

// NewIntent is a stub here: the type-assert-and-refuse contract belongs to
// the real families (tasks A7-A9). The seam test only needs the method to
// exist and to name its intent honestly.
func (fakeBitcoin) NewIntent(chainGID string, p chain.Params) (chain.Intent, error) {
	return chain.Intent{ChainGID: chainGID, Kind: p.Kind()}, nil
}

// Deadline: Bitcoin has no network-imposed one, which is the answer this
// method exists to be able to give.
func (fakeBitcoin) Deadline(chain.Intent, int64) (int64, bool) { return 0, false }

func (f fakeBitcoin) Prepare(acc chain.Account, _ chain.Intent) (chain.SigningPlan, error) {
	requests := make([]chain.SigningRequest, f.inputs)
	for i := range requests {
		requests[i] = chain.SigningRequest{Index: i, Message: []byte{byte(i)}, Label: "input"}
	}

	return chain.SigningPlan{Account: acc, Requests: requests}, nil
}

func (fakeBitcoin) View(_ chain.Account, i chain.Intent) (chain.View, error) {
	return chain.View{Kind: i.Kind, Form: chain.FormTransaction}, nil
}

func (fakeBitcoin) Assemble(_ chain.Intent, plan chain.SigningPlan,
	sigs []chain.Signature) (chain.Assembled, error) {
	err := chain.CheckCoverage(plan, sigs)
	if err != nil {
		return chain.Assembled{}, err
	}

	return chain.Assembled{Form: chain.FormTransaction, Raw: []byte{0x01}, TxID: "txid"}, nil
}

// fakeParams is the Params stand-in the seam's compile-time check needs: two
// accessors, no payload, which is all the seam itself ever reads. The
// concrete payload types -- evm.TransferParams and friends -- belong to the
// families, which type-assert them inside NewIntent.
type fakeParams struct{}

func (fakeParams) Family() protocol.Family   { return protocol.FamilyBitcoin }
func (fakeParams) Kind() protocol.IntentKind { return protocol.IntentKind("transfer") }
func (fakeParams) Form() chain.Form          { return chain.FormTransaction }

func sigsFor(plan chain.SigningPlan) []chain.Signature {
	out := make([]chain.Signature, len(plan.Requests))
	for i := range out {
		out[i] = chain.Signature{Index: plan.Requests[i].Index, Value: []byte{0xAA}}
	}

	return out
}

// freshSecp256k1Pub returns a fresh 65-byte SEC1 uncompressed public key.
// The keys are generated per test rather than fixed in a table: a table of
// points is exactly where a wrong-but-plausible byte sneaks in unseen.
func freshSecp256k1Pub(t *testing.T) []byte {
	t.Helper()

	key, err := crypto.GenerateKey()
	require.NoError(t, err, "GenerateKey: %v", err)

	return crypto.FromECDSAPub(&key.PublicKey)
}

// freshEd25519Pub returns a fresh 32-byte Ed25519 public key, the encoding
// the ed25519 profile validates.
func freshEd25519Pub(t *testing.T) []byte {
	t.Helper()

	pub, _, err := ed25519.GenerateKey(crand.Reader)
	require.NoError(t, err, "GenerateKey: %v", err)

	return pub
}

// TestFakeFamilySatisfiesTheSeam is a compile-time assertion with a runtime
// body: the fake must implement all nine methods, and the two a family is
// most likely to leave half-alive -- Networks and Deadline -- are the ones
// nothing else in this package calls.
func TestFakeFamilySatisfiesTheSeam(t *testing.T) {
	t.Parallel()

	var family chain.Family = fakeBitcoin{inputs: 1}

	require.Equal(t, protocol.FamilyBitcoin, family.ID())
	require.NotEmpty(t, family.Actions(), "a family with a NewIntent must name at least one action")

	networks, ok := family.Networks(protocol.AddressFormatP2WPKH)
	require.True(t, ok)
	require.Equal(t, "bip122", networks.Namespace)

	acc := chain.Account{Format: protocol.AddressFormatP2WPKH}

	addr, err := family.DeriveAddress(acc)
	require.NoError(t, err)
	require.NotEmpty(t, addr)

	intent, err := family.NewIntent("bip122:000000000019d6689c085ae165831e93", fakeParams{})
	require.NoError(t, err)
	require.Equal(t, "bip122:000000000019d6689c085ae165831e93", intent.ChainGID)
	require.Equal(t, protocol.IntentKind("transfer"), intent.Kind)

	_, hasDeadline := family.Deadline(intent, 0)
	require.False(t, hasDeadline, "Bitcoin has no network deadline")

	plan, err := family.Prepare(acc, intent)
	require.NoError(t, err)

	view, err := family.View(acc, intent)
	require.NoError(t, err)
	require.Equal(t, intent.Kind, view.Kind)

	assembled, err := family.Assemble(intent, plan, sigsFor(plan))
	require.NoError(t, err)
	require.Equal(t, chain.FormTransaction, assembled.Form)
}

// TestAssembledCarriesForm is a literal round trip: Form is a field of
// Assembled like Raw and TxID, not derived from either, so a family that
// sets it must see it survive unchanged.
func TestAssembledCarriesForm(t *testing.T) {
	t.Parallel()

	a := chain.Assembled{Form: chain.FormIngredient, Raw: []byte{0x01, 0x02}, TxID: "abc"}

	require.Equal(t, chain.FormIngredient, a.Form)
	require.Equal(t, []byte{0x01, 0x02}, a.Raw)
	require.Equal(t, "abc", a.TxID)
}

// TestNetworkSetContains: an empty References list means "any chain in this
// namespace", which is how a family says it has no opinion about the
// reference without having to enumerate every chain id in existence. It is
// NOT "any chain at all" -- the namespace still has to match, or an EVM
// account would accept a Bitcoin chain id.
func TestNetworkSetContains(t *testing.T) {
	t.Parallel()

	anyEVM := chain.NetworkSet{Namespace: "eip155"}
	require.True(t, anyEVM.Contains("eip155:1"))
	require.True(t, anyEVM.Contains("eip155:11155111"))
	require.True(t, anyEVM.Contains("eip155:999999"))
	require.False(t, anyEVM.Contains("bip122:000000000019d6689c085ae165831e93"),
		"an empty reference list still fixes the namespace")
	require.False(t, anyEVM.Contains("eip155"), "a chain id needs a reference")
	require.False(t, anyEVM.Contains("eip155:"), "an empty reference is not a reference")
	require.False(t, anyEVM.Contains(""))

	sepoliaOnly := chain.NetworkSet{Namespace: "eip155", References: []string{"11155111"}}
	require.True(t, sepoliaOnly.Contains("eip155:11155111"))
	require.False(t, sepoliaOnly.Contains("eip155:1"),
		"a non-empty reference list admits only what it lists")
	require.False(t, sepoliaOnly.Contains("bip122:11155111"))

	// A zero NetworkSet admits nothing: the value a family returns beside
	// false must not accidentally mean "any chain in the empty namespace".
	require.False(t, chain.NetworkSet{}.Contains("eip155:1"))
	require.False(t, chain.NetworkSet{}.Contains(":1"))
}

func TestInterfaceAdmitsMultipleRequestsPerIntent(t *testing.T) {
	t.Parallel()

	bitcoin := fakeBitcoin{inputs: 3}

	plan, err := bitcoin.Prepare(chain.Account{}, chain.Intent{ChainGID: "bip122:x"})
	require.NoError(t, err)
	require.Len(t, plan.Requests, 3)

	_, err = bitcoin.Assemble(chain.Intent{}, plan, sigsFor(plan))
	require.NoError(t, err)

	_, err = bitcoin.Assemble(chain.Intent{}, plan, sigsFor(plan)[:1])
	require.ErrorIs(t, err, chain.ErrSignatureCountMismatch)
}

// The reason Signature carries an explicit Index: with three inputs, two
// signatures for input 0 and none for input 2 is the same slice length as
// the correct answer. Coverage, not count, is the property.
func TestCoverageRejectsADuplicatedIndex(t *testing.T) {
	t.Parallel()

	bitcoin := fakeBitcoin{inputs: 3}
	plan, _ := bitcoin.Prepare(chain.Account{}, chain.Intent{})
	bad := sigsFor(plan)
	bad[2].Index = 0

	_, err := bitcoin.Assemble(chain.Intent{}, plan, bad)
	require.ErrorIs(t, err, chain.ErrSignatureIndexDuplicated)
}

// CheckCoverage's third failure mode, distinct from both a wrong count and a
// duplicated index: a right-length sigs slice where one signature answers a
// request index the plan never asked for at all.
func TestCoverageRejectsAnUnknownIndex(t *testing.T) {
	t.Parallel()

	bitcoin := fakeBitcoin{inputs: 3}
	plan, _ := bitcoin.Prepare(chain.Account{}, chain.Intent{})
	bad := sigsFor(plan)
	bad[2].Index = 5 // no SigningRequest in the plan carries index 5

	_, err := bitcoin.Assemble(chain.Intent{}, plan, bad)
	require.ErrorIs(t, err, chain.ErrSignatureIndexUnknown)
}

// TestNewAccountDerivesTheSuiteFromTheFormat walks one format per suite in
// the protocol table and checks the suite came from the table, not from the
// key: the same secp256k1 key is an evm, a tron and five Bitcoin accounts,
// and which one it is lives in Format alone.
func TestNewAccountDerivesTheSuiteFromTheFormat(t *testing.T) {
	t.Parallel()

	cases := []struct {
		format protocol.AddressFormat
		suite  protocol.Suite
		pub    func(t *testing.T) []byte
	}{
		{protocol.AddressFormatEVM, protocol.SuiteCBMPCEcdsaMPACv1, freshSecp256k1Pub},
		{protocol.AddressFormatTron, protocol.SuiteCBMPCEcdsaMPACv1, freshSecp256k1Pub},
		{protocol.AddressFormatP2WPKH, protocol.SuiteCBMPCEcdsaMPACv1, freshSecp256k1Pub},
		{protocol.AddressFormatP2TR, protocol.SuiteCBMPCSchnorrMPACv1, freshSecp256k1Pub},
		{protocol.AddressFormatSolana, protocol.SuiteCBMPCEddsaMPACv1, freshEd25519Pub},
	}

	for _, tc := range cases {
		pub := tc.pub(t)

		acc, err := chain.NewAccount(tc.format, pub)
		require.NoError(t, err, "format %s", tc.format)
		require.Equal(t, tc.format, acc.Format, "format %s", tc.format)
		require.Equal(t, tc.suite, acc.Suite, "format %s", tc.format)
		require.Equal(t, pub, acc.PublicKey, "format %s", tc.format)
	}
}

func TestNewAccountRefusesAMalformedKey(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		pub  []byte
	}{
		{"empty", nil},
		{"compressed SEC1", append([]byte{0x02}, make([]byte, 32)...)},
		{"right length, not a point", append([]byte{0x04}, make([]byte, 64)...)},
	}

	for _, tc := range cases {
		_, err := chain.NewAccount(protocol.AddressFormatEVM, tc.pub)
		require.ErrorIs(t, err, chain.ErrPublicKeyMalformed, tc.name)
		require.ErrorIs(t, err, keyprofile.ErrKeyMalformed, tc.name)
	}
}

// Both an undeclared format string and a declared script format derive no
// single-key suite, so neither can found an account.
func TestNewAccountRefusesAnUnknownFormat(t *testing.T) {
	t.Parallel()

	for _, format := range []protocol.AddressFormat{
		"no-such-format", protocol.AddressFormatP2WSH, protocol.AddressFormatP2WSHTestnet,
	} {
		_, err := chain.NewAccount(format, []byte{})
		require.ErrorIs(t, err, chain.ErrUnsupportedAddressFormat, "format %s", format)
	}
}

func (fakeBitcoin) DecodeParams(chain.Intent) (chain.Params, error) {
	return nil, chain.ErrKindUnsupported
}
