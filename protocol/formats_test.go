package protocol_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/protocol"
)

// TestEveryAddressFormatHasASpec walks the GENERATED vocabulary, not a
// restated list: every value the ENUM block produces must have a row in the
// formats table, visible from the outside as a family and a CAIP-2 namespace
// answering for it. A format added to the ENUM block without a table row
// fails here before it fails any caller.
func TestEveryAddressFormatHasASpec(t *testing.T) {
	t.Parallel()

	for _, format := range protocol.AddressFormatValues() {
		_, hasFamily := protocol.FamilyOf(format)
		require.True(t, hasFamily, "format %s has no formats-table row", format)

		require.NotEmpty(t, protocol.NamespaceOf(format),
			"format %s has no CAIP-2 namespace in the formats table", format)
	}

	_, hasFamily := protocol.FamilyOf("nonesuch")
	require.False(t, hasFamily, "an undeclared address format was given a family")
}

// TestFamilyOfMatchesTheTable restates the table's family column. The
// interesting rows are the ten Bitcoin ones, which do not name their family
// in the value itself -- the case a switch was most likely to get wrong by
// forgetting a testnet twin.
func TestFamilyOfMatchesTheTable(t *testing.T) {
	t.Parallel()

	cases := []struct {
		format protocol.AddressFormat
		family protocol.Family
	}{
		{protocol.AddressFormatEVM, protocol.FamilyEVM},
		{protocol.AddressFormatSolana, protocol.FamilySolana},
		{protocol.AddressFormatTron, protocol.FamilyTron},
		{protocol.AddressFormatP2PKH, protocol.FamilyBitcoin},
		{protocol.AddressFormatP2SH, protocol.FamilyBitcoin},
		{protocol.AddressFormatP2WPKH, protocol.FamilyBitcoin},
		{protocol.AddressFormatP2WSH, protocol.FamilyBitcoin},
		{protocol.AddressFormatP2TR, protocol.FamilyBitcoin},
		{protocol.AddressFormatP2PKHTestnet, protocol.FamilyBitcoin},
		{protocol.AddressFormatP2SHTestnet, protocol.FamilyBitcoin},
		{protocol.AddressFormatP2WPKHTestnet, protocol.FamilyBitcoin},
		{protocol.AddressFormatP2WSHTestnet, protocol.FamilyBitcoin},
		{protocol.AddressFormatP2TRTestnet, protocol.FamilyBitcoin},
	}

	for _, tc := range cases {
		family, ok := protocol.FamilyOf(tc.format)
		require.True(t, ok, "format %s has no family", tc.format)
		require.Equal(t, tc.family, family, "format %s", tc.format)
	}
}

// TestSuiteOfMatchesTheTable restates the table's suite column, including
// the byte-for-byte shape of the two refusals: a script format answers
// ("", false), not a suite that happens to be empty.
func TestSuiteOfMatchesTheTable(t *testing.T) {
	t.Parallel()

	cases := []struct {
		format protocol.AddressFormat
		suite  protocol.Suite
		ok     bool
	}{
		{protocol.AddressFormatEVM, protocol.SuiteCBMPCEcdsaMPACv1, true},
		{protocol.AddressFormatTron, protocol.SuiteCBMPCEcdsaMPACv1, true},
		{protocol.AddressFormatP2PKH, protocol.SuiteCBMPCEcdsaMPACv1, true},
		{protocol.AddressFormatP2SH, protocol.SuiteCBMPCEcdsaMPACv1, true},
		{protocol.AddressFormatP2WPKH, protocol.SuiteCBMPCEcdsaMPACv1, true},
		{protocol.AddressFormatP2PKHTestnet, protocol.SuiteCBMPCEcdsaMPACv1, true},
		{protocol.AddressFormatP2SHTestnet, protocol.SuiteCBMPCEcdsaMPACv1, true},
		{protocol.AddressFormatP2WPKHTestnet, protocol.SuiteCBMPCEcdsaMPACv1, true},
		{protocol.AddressFormatSolana, protocol.SuiteCBMPCEddsaMPACv1, true},
		{protocol.AddressFormatP2TR, protocol.SuiteCBMPCSchnorrMPACv1, true},
		{protocol.AddressFormatP2TRTestnet, protocol.SuiteCBMPCSchnorrMPACv1, true},
		{protocol.AddressFormatP2WSH, "", false},
		{protocol.AddressFormatP2WSHTestnet, "", false},
	}

	for _, tc := range cases {
		suite, ok := protocol.SuiteOf(tc.format)
		require.Equal(t, tc.ok, ok, "format %s: SuiteOf reported %v", tc.format, ok)
		require.Equal(t, tc.suite, suite, "format %s", tc.format)
	}
}

// A script address does not identify a single public key, so SuiteOf must
// refuse it rather than select a single-key derivation.
func TestSuiteOfStillRefusesTheScriptFormats(t *testing.T) {
	t.Parallel()

	for _, format := range []protocol.AddressFormat{
		protocol.AddressFormatP2WSH,
		protocol.AddressFormatP2WSHTestnet,
	} {
		suite, ok := protocol.SuiteOf(format)
		require.False(t, ok, "format %s named a suite; a script format addresses no single key", format)
		require.Empty(t, suite, "format %s answered a non-empty suite with ok=false", format)
	}

	suite, ok := protocol.SuiteOf("nonesuch")
	require.False(t, ok, "an undeclared address format was given a suite")
	require.Empty(t, suite, "an undeclared address format answered a suite")
}

// TestNamespaceOfReadsTheTable checks the namespace column directly: the
// three singleton families name their namespace, and the ten Bitcoin
// formats share bip122.
func TestNamespaceOfReadsTheTable(t *testing.T) {
	t.Parallel()

	cases := []struct {
		format    protocol.AddressFormat
		namespace string
	}{
		{protocol.AddressFormatEVM, "eip155"},
		{protocol.AddressFormatSolana, "solana"},
		{protocol.AddressFormatTron, "tron"},
		{protocol.AddressFormatP2WPKH, "bip122"},
		{protocol.AddressFormatP2TRTestnet, "bip122"},
		{protocol.AddressFormatP2WSHTestnet, "bip122"},
	}

	for _, tc := range cases {
		require.Equal(t, tc.namespace, protocol.NamespaceOf(tc.format), "format %s", tc.format)
	}

	require.Empty(t, protocol.NamespaceOf("nonesuch"),
		"an undeclared address format was given a namespace")
}

// TestFamilyOfChainGIDUsesTheNamespaceTable resolves a chain id by its
// CAIP-2 namespace alone. The id must parse as CAIP-2 first -- which is
// stricter than the string cut it replaces -- and an unknown namespace
// under a well-formed id still answers false rather than a guess.
func TestFamilyOfChainGIDUsesTheNamespaceTable(t *testing.T) {
	t.Parallel()

	cases := []struct {
		chainGID string
		family   protocol.Family
		ok       bool
	}{
		{"eip155:1", protocol.FamilyEVM, true},
		{"eip155:11155111", protocol.FamilyEVM, true},
		{"bip122:000000000019d6689c085ae165831e93", protocol.FamilyBitcoin, true},
		{"tron:3448148188", protocol.FamilyTron, true},
		{"solana:mainnet", protocol.FamilySolana, true},
		{"foo:bar", "", false}, // parses as CAIP-2; no family serves the foo namespace
		{"cosmos:cosmoshub-4", "", false},
		{"eip155", "", false},      // no colon, so no reference
		{"eip155:", "", false},     // empty reference
		{":1", "", false},          // empty namespace
		{"", "", false},            // nothing at all
		{"eip155:REF!", "", false}, // a reference CAIP-2 rejects outright
	}

	for _, tc := range cases {
		family, ok := protocol.FamilyOfChainGID(tc.chainGID)
		require.Equal(t, tc.ok, ok, "chain id %q: FamilyOfChainGID reported %v", tc.chainGID, ok)
		require.Equal(t, tc.family, family, "chain id %q", tc.chainGID)
	}
}

// TestFamiliesOnCoversEveryFamilyOnce walks the generated curve vocabulary:
// every family must be reachable from exactly one curve. A family served by
// two curves, or by none, breaks the one-account-per-format reasoning the
// chain seam is built on.
func TestFamiliesOnCoversEveryFamilyOnce(t *testing.T) {
	t.Parallel()

	seen := make(map[protocol.Family]protocol.Curve, len(protocol.FamilyValues()))

	for _, curve := range protocol.CurveValues() {
		for _, family := range protocol.FamiliesOn(curve) {
			owner, dup := seen[family]
			require.False(t, dup, "family %s is served by both %s and %s", family, owner, curve)
			seen[family] = curve
		}
	}

	for _, family := range protocol.FamilyValues() {
		_, reachable := seen[family]
		require.True(t, reachable, "family %s is not reachable from any curve", family)
	}
}
