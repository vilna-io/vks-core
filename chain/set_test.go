package chain_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// fakeFamily is the smallest thing that satisfies the seam: an identity and
// a network set, with stubs for everything a Set never calls. Every Set test
// drives one of the two resolver methods; the rest exist so the type
// compiles.
type fakeFamily struct {
	id   protocol.Family
	nets chain.NetworkSet
}

func (f fakeFamily) ID() protocol.Family { return f.id }

// Actions is empty: nothing in this file drives a family through NewIntent
// far enough to need a real catalogue.
func (fakeFamily) Actions() []protocol.IntentKind { return nil }

// Networks answers with the family's fixed set for the formats that belong
// to it and refuses every other, the shape a real family has. An empty
// namespace stands for "serves nothing": the zero NetworkSet is what a
// family returns beside false, and the stub gives it the same meaning.
func (f fakeFamily) Networks(a protocol.AddressFormat) (chain.NetworkSet, bool) {
	family, ok := protocol.FamilyOf(a)
	if !ok || family != f.id || f.nets.Namespace == "" {
		return chain.NetworkSet{}, false
	}

	return f.nets, true
}

func (fakeFamily) DeriveAddress(chain.Account) (string, error) { return "fake-address", nil }

func (fakeFamily) NewIntent(chainGID string, p chain.Params) (chain.Intent, error) {
	return chain.Intent{ChainGID: chainGID, Kind: p.Kind()}, nil
}

func (fakeFamily) Deadline(chain.Intent, int64) (int64, bool) { return 0, false }

func (fakeFamily) Prepare(chain.Account, chain.Intent) (chain.SigningPlan, error) {
	return chain.SigningPlan{}, nil
}

func (fakeFamily) View(chain.Account, chain.Intent) (chain.View, error) {
	return chain.View{}, nil
}

func (fakeFamily) Assemble(chain.Intent, chain.SigningPlan, []chain.Signature) (chain.Assembled, error) {
	return chain.Assembled{}, nil
}

// setEntry pairs a family with its protocol identity, and setOf builds a Set
// from entries by assignment. A Set literal keyed by protocol.Family has to
// name all four families to pass the exhaustive linter's map mode -- exactly
// the property that makes an incomplete literal a red lint at a composition
// root -- and these tests need incomplete sets on purpose: an absent family
// is one of the refusals under test.
type setEntry struct {
	id     protocol.Family
	family chain.Family
}

func setOf(entries ...setEntry) chain.Set {
	s := make(chain.Set, len(entries))
	for _, e := range entries {
		s[e.id] = e.family
	}

	return s
}

// evmSet is the set most resolver tests share: one fake EVM family admitting
// any chain id in the eip155 namespace, and nothing else.
func evmSet() chain.Set {
	return setOf(setEntry{
		id: protocol.FamilyEVM,
		family: fakeFamily{
			id:   protocol.FamilyEVM,
			nets: chain.NetworkSet{Namespace: "eip155"},
		},
	})
}

// TestForFormatFindsTheFamilyOfTheFormat: ForFormat resolves the family
// through the address format's own row in the protocol table, not through
// anything the caller computed -- the seam's answer to an account that
// carries its format.
func TestForFormatFindsTheFamilyOfTheFormat(t *testing.T) {
	t.Parallel()

	s := evmSet()

	family, err := s.ForFormat(protocol.AddressFormatEVM)
	require.NoError(t, err)
	require.Equal(t, protocol.FamilyEVM, family.ID())
}

func TestForFormatRefusesAnUnknownFormat(t *testing.T) {
	t.Parallel()

	s := evmSet()

	_, err := s.ForFormat("no-such-format")
	require.ErrorIs(t, err, chain.ErrUnsupportedAddressFormat)
}

// An absent family is a declared format whose family this set does not
// carry -- a process running without its tron member, say. The refusal is
// distinct from an unknown format because the fix differs: deploy the
// family, or correct the format string.
func TestForFormatRefusesAnAbsentFamily(t *testing.T) {
	t.Parallel()

	s := evmSet()

	_, err := s.ForFormat(protocol.AddressFormatTron)
	require.ErrorIs(t, err, chain.ErrFamilyAbsent)
}

// Resolve answers ErrChainGIDUnsupported when the chain id is well-formed
// for the family but outside the format's own network set. The wrong
// reference is the mistake that costs money -- a mainnet account handed a
// testnet id -- so it carries its own sentinel rather than folding into a
// caller-side payload check.
func TestResolveRefusesANetworkOutsideTheFormat(t *testing.T) {
	t.Parallel()

	fam := fakeFamily{
		id:   protocol.FamilyBitcoin,
		nets: chain.NetworkSet{Namespace: "bip122", References: []string{"000000000019d6689c085ae165831e93"}},
	}
	s := setOf(setEntry{id: protocol.FamilyBitcoin, family: fam})

	acc := chain.Account{Format: protocol.AddressFormatP2WPKH}

	_, err := s.Resolve(acc, "bip122:000000000933ea01ad0ee984209779ba")
	require.ErrorIs(t, err, chain.ErrChainGIDUnsupported)
}

func TestResolveReturnsTheFamilyForAnAdmittedNetwork(t *testing.T) {
	t.Parallel()

	s := evmSet()

	acc := chain.Account{Format: protocol.AddressFormatEVM}

	family, err := s.Resolve(acc, "eip155:11155111")
	require.NoError(t, err)
	require.Equal(t, protocol.FamilyEVM, family.ID())
}

// The account is the only carrier of the format here, so Resolve reads
// Format and nothing else: a family whose network set for the format is
// absent altogether is the unsupported-format refusal, not a chain-id one.
func TestResolveRefusesAFormatItsFamilyServesNoNetworksFor(t *testing.T) {
	t.Parallel()

	fam := fakeFamily{id: protocol.FamilyEVM}
	s := setOf(setEntry{id: protocol.FamilyEVM, family: fam})

	acc := chain.Account{Format: protocol.AddressFormatEVM}

	_, err := s.Resolve(acc, "eip155:1")
	require.ErrorIs(t, err, chain.ErrUnsupportedAddressFormat)
}

// Test the shared admission policy directly as well as through family operations.
func TestAdmitAccountRefusesAFormatTheFamilyDoesNotServe(t *testing.T) {
	t.Parallel()

	fam := fakeFamily{
		id:   protocol.FamilyEVM,
		nets: chain.NetworkSet{Namespace: "eip155"},
	}

	err := chain.AdmitAccount(fam, chain.Account{Format: protocol.AddressFormatTron}, "eip155:1")
	require.ErrorIs(t, err, chain.ErrUnsupportedAddressFormat)
}

func TestAdmitAccountRefusesAChainGIDOutsideTheFormatNetworks(t *testing.T) {
	t.Parallel()

	fam := fakeFamily{
		id:   protocol.FamilyBitcoin,
		nets: chain.NetworkSet{Namespace: "bip122", References: []string{"000000000019d6689c085ae165831e93"}},
	}

	err := chain.AdmitAccount(fam, chain.Account{Format: protocol.AddressFormatP2WPKH}, "eip155:11155111")
	require.ErrorIs(t, err, chain.ErrChainGIDUnsupported)
}

// An empty chain ID belongs to no network set.
func TestAdmitAccountRefusesAnEmptyChainGID(t *testing.T) {
	t.Parallel()

	fam := fakeFamily{
		id:   protocol.FamilyEVM,
		nets: chain.NetworkSet{Namespace: "eip155"},
	}

	err := chain.AdmitAccount(fam, chain.Account{Format: protocol.AddressFormatEVM}, "")
	require.ErrorIs(t, err, chain.ErrChainGIDUnsupported)
}

// A chain id with a namespace but no reference is not a CAIP-2 id either.
func TestAdmitAccountRefusesAChainGIDWithNoReference(t *testing.T) {
	t.Parallel()

	fam := fakeFamily{
		id:   protocol.FamilyEVM,
		nets: chain.NetworkSet{Namespace: "eip155"},
	}

	err := chain.AdmitAccount(fam, chain.Account{Format: protocol.AddressFormatEVM}, "eip155:")
	require.ErrorIs(t, err, chain.ErrChainGIDUnsupported)
}

func TestAdmitAccountAcceptsAnAdmittedChainGID(t *testing.T) {
	t.Parallel()

	fam := fakeFamily{
		id:   protocol.FamilyEVM,
		nets: chain.NetworkSet{Namespace: "eip155"},
	}

	err := chain.AdmitAccount(fam, chain.Account{Format: protocol.AddressFormatEVM}, "eip155:11155111")
	require.NoError(t, err)
}

// TestForFormatPanicsWhenASetKeyAndTheFamilyDisagree walks the copy-paste
// failure the exhaustive linter cannot see: the map literal's KEY is a
// family the process serves, the VALUE is a different family's
// implementation. Every lookup through the wrong key then resolves a family
// that answers for another chain -- refusals wearing misleading sentinels
// where it happens to refuse, another family's behaviour where it happens
// to agree -- so the disagreement is a wiring bug of the composition root,
// not a caller-recoverable condition. The check is lazy -- the panic fires
// here, at the first lookup, not at composition -- and that is the recorded
// trade: the wiring stays a plain map literal, and the bug still fails
// loudly, one height lower than the old registry's duplicate-registration
// panic used to.
func TestForFormatPanicsWhenASetKeyAndTheFamilyDisagree(t *testing.T) {
	t.Parallel()

	set := make(chain.Set)
	set[protocol.FamilyBitcoin] = fakeFamily{
		id:   protocol.FamilyEVM,
		nets: chain.NetworkSet{Namespace: "eip155"},
	}

	require.Panics(t, func() {
		_, _ = set.ForFormat(protocol.AddressFormatP2WPKH)
	},
		"ForFormat resolved a set entry whose key and family id disagree")
}

// TestResolvePanicsWhenASetKeyAndTheFamilyDisagree is the same walkthrough
// through Resolve, the entry point everything downstream of an account
// actually calls: the panic must fire before any network question is asked.
func TestResolvePanicsWhenASetKeyAndTheFamilyDisagree(t *testing.T) {
	t.Parallel()

	set := make(chain.Set)
	set[protocol.FamilyBitcoin] = fakeFamily{
		id:   protocol.FamilyEVM,
		nets: chain.NetworkSet{Namespace: "eip155"},
	}

	acc := chain.Account{Format: protocol.AddressFormatP2WPKH}

	require.Panics(t, func() {
		_, _ = set.Resolve(acc, "eip155:11155111")
	},
		"Resolve resolved a set entry whose key and family id disagree")
}

func (fakeFamily) DecodeParams(chain.Intent) (chain.Params, error) {
	return nil, chain.ErrKindUnsupported
}
