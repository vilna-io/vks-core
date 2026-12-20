package protocol_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/protocol"
)

// Family values are wire identifiers; preserve their exact lowercase spelling.
func TestFamilyValuesAreVilnaLowercase(t *testing.T) {
	t.Parallel()

	require.Equal(t, "evm", string(protocol.FamilyEVM))
	require.Equal(t, "bitcoin", string(protocol.FamilyBitcoin))
	require.Equal(t, "tron", string(protocol.FamilyTron))
	require.Equal(t, "solana", string(protocol.FamilySolana))
}

// TestAddressFormatsMirrorVilnaEnum holds the whole enum as a literal, in
// Vilna's own order, hyphens included. Iterating AddressFormats() against
// itself would prove nothing: the point of this test is that the list here
// was typed from
// openapi/api/contract/schemas/address/address_format.yaml and that adding,
// dropping or respelling a value has to be done in both places on purpose.
func TestAddressFormatsMirrorVilnaEnum(t *testing.T) {
	t.Parallel()

	want := []protocol.AddressFormat{
		"evm",
		"solana",
		"tron",
		"p2pkh",
		"p2sh",
		"p2wpkh",
		"p2wsh",
		"p2tr",
		"p2pkh-testnet",
		"p2sh-testnet",
		"p2wpkh-testnet",
		"p2wsh-testnet",
		"p2tr-testnet",
	}

	require.Equal(t, want, protocol.AddressFormats(),
		"AddressFormats() must mirror Vilna's address_format enum verbatim and in order")

	named := []protocol.AddressFormat{
		protocol.AddressFormatEVM,
		protocol.AddressFormatSolana,
		protocol.AddressFormatTron,
		protocol.AddressFormatP2PKH,
		protocol.AddressFormatP2SH,
		protocol.AddressFormatP2WPKH,
		protocol.AddressFormatP2WSH,
		protocol.AddressFormatP2TR,
		protocol.AddressFormatP2PKHTestnet,
		protocol.AddressFormatP2SHTestnet,
		protocol.AddressFormatP2WPKHTestnet,
		protocol.AddressFormatP2WSHTestnet,
		protocol.AddressFormatP2TRTestnet,
	}
	require.Equal(t, want, named,
		"the exported constants must carry the enum's values, not paraphrases of them")
}

// TestFamilyOfEveryFormat covers all thirteen formats: three name their
// family outright and the ten Bitcoin ones do not name it at all, which is
// the case a switch is most likely to get wrong by forgetting a testnet
// twin.
func TestFamilyOfEveryFormat(t *testing.T) {
	t.Parallel()

	want := map[protocol.AddressFormat]protocol.Family{
		protocol.AddressFormatEVM:           protocol.FamilyEVM,
		protocol.AddressFormatTron:          protocol.FamilyTron,
		protocol.AddressFormatSolana:        protocol.FamilySolana,
		protocol.AddressFormatP2PKH:         protocol.FamilyBitcoin,
		protocol.AddressFormatP2SH:          protocol.FamilyBitcoin,
		protocol.AddressFormatP2WPKH:        protocol.FamilyBitcoin,
		protocol.AddressFormatP2WSH:         protocol.FamilyBitcoin,
		protocol.AddressFormatP2TR:          protocol.FamilyBitcoin,
		protocol.AddressFormatP2PKHTestnet:  protocol.FamilyBitcoin,
		protocol.AddressFormatP2SHTestnet:   protocol.FamilyBitcoin,
		protocol.AddressFormatP2WPKHTestnet: protocol.FamilyBitcoin,
		protocol.AddressFormatP2WSHTestnet:  protocol.FamilyBitcoin,
		protocol.AddressFormatP2TRTestnet:   protocol.FamilyBitcoin,
	}

	require.Len(t, want, len(protocol.AddressFormats()),
		"this test does not cover every declared address format")

	for _, format := range protocol.AddressFormats() {
		got, ok := protocol.FamilyOf(format)
		require.True(t, ok, "address format %s has no family", format)
		require.Equal(t, want[format], got, "address format %s", format)

		if strings.HasPrefix(string(format), "p2") {
			require.Equal(t, protocol.FamilyBitcoin, got,
				"every p2* format is Bitcoin's; %s answered %s", format, got)
		}
	}

	_, ok := protocol.FamilyOf("nonesuch")
	require.False(t, ok, "an undeclared address format was given a family")
}

// TestSuiteOfFormat states the nominal suite of every format. The two script
// formats answer false rather than an ECDSA suite: a P2WSH or P2SH-wrapped
// script is not one key's address, so naming a suite for it would promise a
// derivation this module cannot perform.
func TestSuiteOfFormat(t *testing.T) {
	t.Parallel()

	want := map[protocol.AddressFormat]protocol.Suite{
		protocol.AddressFormatEVM:           protocol.SuiteCBMPCEcdsaMPACv1,
		protocol.AddressFormatTron:          protocol.SuiteCBMPCEcdsaMPACv1,
		protocol.AddressFormatP2PKH:         protocol.SuiteCBMPCEcdsaMPACv1,
		protocol.AddressFormatP2SH:          protocol.SuiteCBMPCEcdsaMPACv1,
		protocol.AddressFormatP2WPKH:        protocol.SuiteCBMPCEcdsaMPACv1,
		protocol.AddressFormatP2PKHTestnet:  protocol.SuiteCBMPCEcdsaMPACv1,
		protocol.AddressFormatP2SHTestnet:   protocol.SuiteCBMPCEcdsaMPACv1,
		protocol.AddressFormatP2WPKHTestnet: protocol.SuiteCBMPCEcdsaMPACv1,
		protocol.AddressFormatSolana:        protocol.SuiteCBMPCEddsaMPACv1,
		protocol.AddressFormatP2TR:          protocol.SuiteCBMPCSchnorrMPACv1,
		protocol.AddressFormatP2TRTestnet:   protocol.SuiteCBMPCSchnorrMPACv1,

		// The two script formats name no suite: a P2WSH address is not one
		// key's address, so no single-key suite derives it. They are in the
		// table rather than beside it so that the table stays exhaustive.
		protocol.AddressFormatP2WSH:        "",
		protocol.AddressFormatP2WSHTestnet: "",
	}

	require.Len(t, want, len(protocol.AddressFormats()),
		"this test does not cover every declared address format")

	for format, wantSuite := range want {
		got, ok := protocol.SuiteOf(format)
		require.Equal(t, wantSuite != "", ok,
			"address format %s: SuiteOf reported %v", format, ok)
		require.Equal(t, wantSuite, got, "address format %s", format)
	}

	_, ok := protocol.SuiteOf("nonesuch")
	require.False(t, ok, "an undeclared address format was given a suite")
}

// TestFamilyOfChainGID reads the family off a CAIP-2 namespace alone. Which
// references a namespace admits is the family package's Networks table, not
// this function's business -- so an unknown reference under a known
// namespace still resolves, while a chain id with no namespace separator at
// all does not resolve at all.
func TestFamilyOfChainGID(t *testing.T) {
	t.Parallel()

	cases := map[string]protocol.Family{
		"eip155:1":        protocol.FamilyEVM,
		"eip155:11155111": protocol.FamilyEVM,
		"bip122:000000000019d6689c085ae165831e93": protocol.FamilyBitcoin,
		"tron:3448148188":                         protocol.FamilyTron,
		"solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp": protocol.FamilySolana,
	}

	for chainGID, wantFamily := range cases {
		got, ok := protocol.FamilyOfChainGID(chainGID)
		require.True(t, ok, "chain id %q has no family", chainGID)
		require.Equal(t, wantFamily, got, "chain id %q", chainGID)
	}

	for _, chainGID := range []string{
		"cosmos:x", // a namespace this module does not serve
		"eip155",   // no separator, so no reference either
		"eip155:",  // empty reference
		":1",       // empty namespace
		"",
	} {
		_, ok := protocol.FamilyOfChainGID(chainGID)
		require.False(t, ok, "chain id %q resolved to a family", chainGID)
	}
}

// TestCurveNamesAreLowercase and its Scheme twin below hold the half of D12
// that is easiest to lose: an enum whose VALUES stayed uppercase while its
// neighbours went lowercase reads as correct in Go source, because the
// constant names are capitalised either way.
func TestCurveNamesAreLowercase(t *testing.T) {
	t.Parallel()

	require.Equal(t, "secp256k1", string(protocol.CurveSecp256k1))
	require.Equal(t, "ed25519", string(protocol.CurveEd25519))
}

func TestSchemeNamesAreLowercase(t *testing.T) {
	t.Parallel()

	require.Equal(t, "ecdsa_mpc", string(protocol.SchemeECDSAMPC))
	require.Equal(t, "eddsa_mpc", string(protocol.SchemeEdDSAMPC))
	require.Equal(t, "schnorr_mpc", string(protocol.SchemeSchnorrMPC))
}

// One secp256k1 key serves EVM, Tron and Bitcoin; Solana needs its own.
func TestFamiliesOnSecp256k1(t *testing.T) {
	t.Parallel()

	require.ElementsMatch(t,
		[]protocol.Family{protocol.FamilyEVM, protocol.FamilyBitcoin, protocol.FamilyTron},
		protocol.FamiliesOn(protocol.CurveSecp256k1))
}

func TestSolanaIsNotOnSecp256k1(t *testing.T) {
	t.Parallel()

	require.NotContains(t, protocol.FamiliesOn(protocol.CurveSecp256k1), protocol.FamilySolana,
		"Solana listed on secp256k1: it is an ed25519 chain and needs a separate account")
}

func TestEverySuiteDeclaresItsCurve(t *testing.T) {
	t.Parallel()

	for _, s := range protocol.Suites() {
		_, ok := protocol.CurveOf(s)
		require.True(t, ok, "suite %s has no curve declared in CurveOf", s)
	}
}

func TestSuiteSchemeMappingIsComplete(t *testing.T) {
	t.Parallel()

	cases := []struct {
		suite  protocol.Suite
		scheme protocol.Scheme
	}{
		{protocol.SuiteCBMPCEcdsaMPACv1, protocol.SchemeECDSAMPC},
		{protocol.SuiteCBMPCEddsaMPACv1, protocol.SchemeEdDSAMPC},
		{protocol.SuiteCBMPCSchnorrMPACv1, protocol.SchemeSchnorrMPC},
	}

	suites := make([]protocol.Suite, len(cases))

	for i, testCase := range cases {
		suites[i] = testCase.suite

		got, ok := protocol.SchemeOf(testCase.suite)
		require.True(t, ok, "suite %s has no scheme mapping", testCase.suite)
		require.Equal(t, testCase.scheme, got, "suite %s", testCase.suite)
	}

	require.ElementsMatch(t, protocol.Suites(), suites,
		"suite/scheme cases do not cover the declared suite registry")
}

// Suites() is hand-maintained, so iterating it proves nothing on its own: a
// suite added to the constants and forgotten here would leave every loop
// above silently passing. The count is asserted so adding one forces this
// test to be read and edited, which is the moment to ask whether CurveOf
// knows it too.
func TestSuitesIsComplete(t *testing.T) {
	t.Parallel()

	require.Len(t, protocol.Suites(), 3,
		"Suites() must list 3 suites; add the new one here and to CurveOf, "+
			"then update this count deliberately")
}

func TestOnlySignerProtocolV2IsSupported(t *testing.T) {
	t.Parallel()

	require.Equal(t, []protocol.SignerProtocolVersion{protocol.SignerProtocolV2}, protocol.SignerProtocolVersions())
	require.True(t, protocol.SupportsSignerProtocol(protocol.SignerProtocolV2))
	require.False(t, protocol.SupportsSignerProtocol(protocol.SignerProtocolV1))
	require.False(t, protocol.SupportsSignerProtocol(0))
	require.False(t, protocol.SupportsSignerProtocol(3))
}

// The EdDSA suite is not decoration: Solana cannot share the secp256k1
// account, and chain.Family.SuiteFor must be able to say so.
func TestSolanaSuiteIsOnADifferentCurve(t *testing.T) {
	t.Parallel()

	curve, ok := protocol.CurveOf(protocol.SuiteCBMPCEddsaMPACv1)
	require.True(t, ok, "the EdDSA suite has no curve declared")
	require.Equal(t, protocol.CurveEd25519, curve)
}

// And the Schnorr one is: Taproot is a different scheme on the SAME curve,
// which is exactly the case a singular Suite() could not express.
func TestSchnorrSuiteSharesBitcoinsCurve(t *testing.T) {
	t.Parallel()

	curve, ok := protocol.CurveOf(protocol.SuiteCBMPCSchnorrMPACv1)
	require.True(t, ok, "the Schnorr suite has no curve declared")
	require.Equal(t, protocol.CurveSecp256k1, curve,
		"Schnorr/Taproot must sit on secp256k1, got %s", curve)
}
