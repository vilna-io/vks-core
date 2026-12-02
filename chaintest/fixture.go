package chaintest

import (
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// Fixture carries one family's public conformance values: the account the
// family derives an address for, one valid intent on an admitted network,
// one intent's worth of signatures, and the foreign values the family must
// refuse. Run drives the family through every invariant the seam promises
// using nothing but what the fixture holds.
//
// Everything here is public by construction -- a public key, an address,
// a canonical intent, signatures that already exist in golden files. No
// fixture field ever carries private key material, a decrypted payload or
// anything else a leaked test artifact would turn into a loss (the "secrets
// never leave" hard constraint): a conformance kit is a test artifact by
// definition.
type Fixture struct {
	// Format is the address format the account is built from. It must be a
	// declared format, and its family must be f: the first two checks pin
	// exactly that.
	Format protocol.AddressFormat

	// PublicKey is the account's public key in the encoding the format's
	// suite prescribes -- SEC1 uncompressed for secp256k1, 32 raw bytes for
	// ed25519. chain.NewAccount validates it before anything else runs.
	PublicKey []byte

	// Address is what DeriveAddress must return for the account above.
	Address string

	// ChainGID is a CAIP-2 chain id the format is admitted on -- the network
	// the valid intent is built for.
	ChainGID string

	// ForeignGID is a CAIP-2 chain id OUTSIDE Networks(Format): another
	// namespace, or another reference in the same one. NewIntent must refuse
	// it with chain.ErrChainGIDUnsupported, and -- for a fixture whose
	// payload binds no chain id -- it is the forged wrapper the
	// Prepare-level check stages, refused by the family's own network
	// admission with the same sentinel.
	ForeignGID string

	// Params builds the valid intent: the family's own concrete Params type
	// with the values the fixture's signatures answer.
	Params chain.Params

	// ForeignParams is a Params implementation belonging to NO family --
	// chaintest.ForeignParams() exists so a fixture never has to invent one.
	// NewIntent must refuse it with chain.ErrParamsForeign.
	ForeignParams chain.Params

	// ForeignKind is an intent kind the family does NOT declare in
	// Actions() -- what checkActions stages against NewIntent to prove the
	// family's admission table is honest, not merely that its own params
	// type is closed (that is checkForeignParams' job). Zero value defaults
	// to "chaintest_foreign" (Fixture.foreignKind): a fixture only sets
	// this when that default happens to collide with a kind the family
	// under test actually accepts.
	ForeignKind protocol.IntentKind

	// PayloadBindsChainGID declares which mechanism holds the family's
	// network guarantee at Prepare, and the forged-wrapper check demands
	// the matching refusal from the family:
	//
	//   - true -- the payload encoding itself carries the chain id, the way
	//     EVM's chain id sits inside the EIP-155 signing hash.
	//     The check swaps the wrapper to ANOTHER ADMITTED chain id of the
	//     format, and Prepare must refuse with chain.ErrIntentInvalid: only
	//     the payload's own comparison can see that disagreement.
	//   - false -- the payload has no network field to check (tron
	//     raw_data, bitcoin's BIP-143 sighash). The check forges the
	//     wrapper with ForeignGID, a chain id OUTSIDE Networks(Format), and
	//     Prepare must refuse with chain.ErrChainGIDUnsupported: network
	//     admission is the family's own defense, owed even to a direct
	//     Prepare call with no Set.Resolve in front of it.
	//
	// Either way the check runs; neither value skips it. The only skip is a
	// true fixture whose format admits no second chain id to swap to.
	PayloadBindsChainGID bool

	// Signatures answer the signing plan Prepare builds for Params: one
	// signature per request, right indexes, values the family's Assemble
	// verifies -- in production taken from the family's own golden files.
	Signatures []chain.Signature

	// RawTx is the byte-exact Assemble output, when the family's golden
	// files pin one. Nil skips the byte comparison and checks TxID only.
	RawTx []byte
}

// defaultForeignKind is used when ForeignKind is unset. Fixtures must override it
// if their family supports an action with this name.
const defaultForeignKind protocol.IntentKind = "chaintest_foreign"

// foreignKind returns the fixture's own ForeignKind, or the kit's default
// when the fixture leaves it unset.
func (fixture Fixture) foreignKind() protocol.IntentKind {
	if fixture.ForeignKind != "" {
		return fixture.ForeignKind
	}

	return defaultForeignKind
}

// foreignParams is the Params stand-in no family may accept: it belongs to
// "chaintest", a family name outside the protocol vocabulary, so a family
// that builds an intent from it has lost its one closure over its own
// params type. NewIntent's type-assert is that closure (Go has no
// cross-package sealed types), and ErrParamsForeign is its answer; a stub
// family that owns no Params type at all refuses this value the same way
// (chain/solana is the worked example).
type foreignParams struct{}

func (foreignParams) Family() protocol.Family { return protocol.Family("chaintest") }

// Kind returns an arbitrary non-empty kind (protocol.IntentKind.IsValid's
// one invariant): checkForeignParams' refusal is decided by NewIntent's
// type-assert to its own concrete Params type, never by this value.
func (foreignParams) Kind() protocol.IntentKind { return protocol.IntentKind("transfer") }

func (foreignParams) Form() chain.Form { return chain.FormTransaction }

// ForeignParams returns the params no family may accept. A function, not a
// var: callers cannot mutate a shared value they never saw the concrete
// type of, and the Params interface stays a boundary rather than becoming
// package state.
func ForeignParams() chain.Params {
	return foreignParams{}
}

// foreignKindParams is a chain.Params belonging to the fixture's OWN
// family -- unlike foreignParams, which belongs to none -- but naming a
// kind Actions() does not declare. checkActions stages it to prove
// NewIntent's admission table is what refuses an unsupported kind
// (chain.ErrKindUnsupported), a refusal distinct from checkForeignParams'
// type-level one (chain.ErrParamsForeign): a family passed foreignParams
// would refuse it for the wrong reason before the kind is ever read.
type foreignKindParams struct {
	family protocol.Family
	kind   protocol.IntentKind
}

func (p foreignKindParams) Family() protocol.Family   { return p.family }
func (p foreignKindParams) Kind() protocol.IntentKind { return p.kind }
func (foreignKindParams) Form() chain.Form            { return chain.FormTransaction }
