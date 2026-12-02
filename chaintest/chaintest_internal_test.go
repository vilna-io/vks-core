package chaintest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// The self-test lives in the package itself (the *_internal_test.go name is
// the convention the testpackage linter skips) because the checks Run wraps
// are unexported and the negative cases must reach them directly. The
// goleak barrier stays in the external main_test.go.

// The self-test's two halves. The green half drives Run over a fake family
// that satisfies every invariant, which proves the plumbing reaches live
// code. The red half is a family that accepts another family's Params --
// the seam's one closure lost -- and its failure is asserted against
// checkForeignParams directly: Run reports subtest failures through the
// caller's *testing.T, and an in-process wrapper cannot intercept them.
// The checks being plain (family, fixture) -> error functions is what keeps the
// negative cases testable at all.

const (
	// The two CAIP-2 bip122 references the fake family admits: the mainnet
	// and testnet3 genesis hashes, that namespace's canonical references.
	// Public values, like everything else in this module.
	fakeMainnetRef  = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
	fakeTestnet3Ref = "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943"

	// fakeNamespace is the CAIP-2 namespace of the fake family's chain ids.
	fakeNamespace = "bip122"

	// fakeChainGID is the fixture's admitted network.
	fakeChainGID = fakeNamespace + ":" + fakeMainnetRef

	// fakeVersion is the one payload version fakeDecode accepts, the way a
	// real family's canonical decoder pins its wire version.
	fakeVersion = "fake/transfer/v1"

	// fakeRequestIndex is the index of the fake family's single request.
	fakeRequestIndex = 0

	// The fake family's Actions and NewIntent share this supported kind.
	fakeKindTransfer protocol.IntentKind = "transfer"

	// fixturePublicKeyHex is a 65-byte SEC1 uncompressed secp256k1 public
	// key, the encoding the ecdsa suite's profile validates. A public value:
	// a conformance fixture is a test artifact, and no private key material
	// ever enters this module (the "secrets never leave" hard constraint).
	fixturePublicKeyHex = "0400058fd531ffe3a21489ee605015c3744023b9f54e1c47f039b58c6e442bc63f" +
		"3c6ab85662848b7b8fa390295c3b25777620ea980ce1da4d5581a84c59796f39"
)

// fakeFamily is a minimal transfer-only chain.Family built for this
// self-test: real enough that every check in Run exercises live code, and
// small enough that one screen shows why each answer is correct. Its wire
// shape is Bitcoin's (one namespace, two references, one request per
// transfer) with none of Bitcoin's crypto: the payload is a plain
// NUL-separated record, the signature is the digest of the digest, and
// Assemble recomputes both.
type fakeFamily struct {
	// refs are the admitted bip122 references; nil means the default two,
	// which is what makes the payload-vs-wrapper check applicable.
	refs []string

	// acceptForeignParams turns the family into the seam's violation:
	// NewIntent accepts any Params instead of type-asserting its own. The
	// red half of the self-test.
	acceptForeignParams bool

	// skipPayloadNetworkCheck drops the wrapper-vs-payload network
	// comparison from Prepare: the mutant checkPrepareSwappedChainGID must
	// catch, because a family that skips it will assemble a signature over
	// a payload naming a different network than the one the caller saw.
	skipPayloadNetworkCheck bool

	// skipKindGate drops the kind gate from Prepare, View and Assemble: the
	// mutant checkUndeclaredKindAtEntryPoints must catch, because a family
	// that only checks Kind inside NewIntent leaves every hub-supplied
	// wrapper unchecked at the doors a ceremony actually arrives through.
	skipKindGate bool

	// admitNetworkInPrepare enforces wrapper admission when the payload carries
	// no chain ID. Without either network defense, conformance must fail.
	admitNetworkInPrepare bool
}

func (fakeFamily) ID() protocol.Family { return protocol.FamilyBitcoin }

func (family fakeFamily) Networks(a protocol.AddressFormat) (chain.NetworkSet, bool) {
	if a != protocol.AddressFormatP2WPKH {
		return chain.NetworkSet{Namespace: "", References: nil}, false
	}

	return chain.NetworkSet{Namespace: fakeNamespace, References: family.admittedRefs()}, true
}

func (fakeFamily) DeriveAddress(acc chain.Account) (string, error) {
	if acc.Format != protocol.AddressFormatP2WPKH {
		return "", chain.ErrUnsupportedAddressFormat
	}

	return fakeAddress(acc.PublicKey), nil
}

// NewIntent's admission order mirrors chain.go's own refusal precedence --
// family, then kind, then chain id -- rather than the single type-assert a
// real family collapses the first two steps into: foreignKindParams (same
// family, a kind Actions() does not declare) needs to reach the kind gate
// on its own family, which a bare p.(fakeParams) assert could never do (it
// is not this test file's fakeParams, whatever its Family() reports).
func (family fakeFamily) NewIntent(chainGID string, p chain.Params) (chain.Intent, error) {
	// chain.NilParams, not `p == nil`: a typed nil pointer to fakeParams is
	// not a nil interface, and the accessors below are value receivers --
	// the very hole checkNilParams stages against every family.
	if chain.NilParams(p) {
		return chain.Intent{}, chain.ErrParamsForeign
	}

	if !family.acceptForeignParams && p.Family() != family.ID() {
		return chain.Intent{}, fmt.Errorf("%w: params are %q's, not this family's", chain.ErrParamsForeign, p.Family())
	}

	if p.Kind() != fakeKindTransfer {
		return chain.Intent{}, fmt.Errorf("%w: %q", chain.ErrKindUnsupported, p.Kind())
	}

	// The concrete-type assert still runs, but only after family and kind
	// are settled: it is what supplies fakeEncode its fields, not what
	// decides ErrParamsForeign. acceptForeignParams keeps tolerating a
	// non-fakeParams value here (falling back to the zero value) exactly
	// as it did before this method's admission order changed.
	params, ok := p.(fakeParams)
	if !ok && !family.acceptForeignParams {
		return chain.Intent{}, fmt.Errorf("%w: params are not this family's own concrete type", chain.ErrParamsForeign)
	}

	ns, ref, found := strings.Cut(chainGID, ":")
	if !found || ns != fakeNamespace || !slices.Contains(family.admittedRefs(), ref) {
		return chain.Intent{}, fmt.Errorf("%w: %q", chain.ErrChainGIDUnsupported, chainGID)
	}

	return chain.Intent{
		ChainGID: chainGID,
		Kind:     fakeKindTransfer,
		Payload:  fakeEncode(chainGID, params),
	}, nil
}

// Deadline: the fake network imposes none, which is a legal answer.
func (fakeFamily) Deadline(chain.Intent, int64) (int64, bool) { return 0, false }

func (family fakeFamily) Prepare(acc chain.Account, i chain.Intent) (chain.SigningPlan, error) {
	err := family.admitKind(i.Kind)
	if err != nil {
		return chain.SigningPlan{}, err
	}

	err = chain.ValidateAccount(acc)
	if err != nil {
		return chain.SigningPlan{}, fmt.Errorf("validating the account: %w", err)
	}

	if family.admitNetworkInPrepare {
		// Use the shared policy so removing admission makes conformance fail.
		err = chain.AdmitAccount(family, acc, i.ChainGID)
		if err != nil {
			return chain.SigningPlan{}, err
		}
	}

	rec, err := fakeDecode(i.Payload)
	if err != nil {
		return chain.SigningPlan{}, err
	}

	if !family.skipPayloadNetworkCheck && rec.gid != i.ChainGID {
		return chain.SigningPlan{}, fmt.Errorf("%w: payload was built for %q, the intent carries %q",
			chain.ErrIntentInvalid, rec.gid, i.ChainGID)
	}

	return chain.SigningPlan{
		Account: acc,
		Requests: []chain.SigningRequest{{
			Index:   fakeRequestIndex,
			Message: fakeDigest(i.Payload),
			Label:   "transaction",
		}},
	}, nil
}

// Actions answers with the one kind this fake accepts, the way NewIntent's
// own kind check already enforces it.
func (fakeFamily) Actions() []protocol.IntentKind {
	return []protocol.IntentKind{fakeKindTransfer}
}

// View builds its digests from the plan Prepare itself returns for i,
// rather than recomputing fakeDigest independently: a conforming family's
// View and Prepare cannot drift apart by construction, and only a mutant
// that overrides View (wrongViewFamily) introduces the disagreement
// checkView exists to catch.
func (family fakeFamily) View(acc chain.Account, i chain.Intent) (chain.View, error) {
	err := family.admitKind(i.Kind)
	if err != nil {
		return chain.View{}, err
	}

	rec, err := fakeDecode(i.Payload)
	if err != nil {
		return chain.View{}, err
	}

	plan, err := family.Prepare(acc, i)
	if err != nil {
		return chain.View{}, err
	}

	digests := make([][]byte, len(plan.Requests))
	for idx, request := range plan.Requests {
		digests[idx] = request.Message
	}

	body, err := json.Marshal(struct {
		To        string `json:"to"`
		AmountSat uint64 `json:"amount_sat"`
		Network   string `json:"network"`
	}{To: rec.to, AmountSat: rec.amountSat, Network: i.ChainGID})
	if err != nil {
		return chain.View{}, err
	}

	return chain.View{Kind: i.Kind, Form: chain.FormTransaction, Digests: digests, Body: body}, nil
}

func (family fakeFamily) Assemble(i chain.Intent, plan chain.SigningPlan,
	sigs []chain.Signature) (chain.Assembled, error) {
	err := family.admitKind(i.Kind)
	if err != nil {
		return chain.Assembled{}, err
	}

	digest := fakeDigest(i.Payload)

	for _, request := range plan.Requests {
		if !bytes.Equal(request.Message, digest) {
			return chain.Assembled{}, fmt.Errorf("%w: request %d does not answer this intent",
				chain.ErrPlanMismatch, request.Index)
		}
	}

	err = chain.CheckCoverage(plan, sigs)
	if err != nil {
		return chain.Assembled{}, fmt.Errorf("checking signature coverage: %w", err)
	}

	for _, sig := range sigs {
		if !bytes.Equal(sig.Value, fakeSignature(digest)) {
			return chain.Assembled{}, fmt.Errorf("%w: signature for request %d does not verify",
				chain.ErrAssemblyFailed, sig.Index)
		}
	}

	// Form is the params' own answer, the way a real family reports it: the
	// assemble check compares the two, so a fake that left it at the zero
	// value would fail the kit for a reason no real family shares.
	return chain.Assembled{
		Form: fakeParams{}.Form(),
		Raw:  i.Payload,
		TxID: hex.EncodeToString(digest),
	}, nil
}

func (fakeFamily) DecodeParams(i chain.Intent) (chain.Params, error) {
	rec, err := fakeDecode(i.Payload)
	if err != nil {
		return nil, err
	}

	return fakeParams{To: rec.to, AmountSat: rec.amountSat}, nil
}

// admitKind is the gate every real family runs before it decodes a
// payload: a wrapper naming a kind Actions() does not declare is refused
// where it arrives, not where its bytes fail to parse.
func (family fakeFamily) admitKind(kind protocol.IntentKind) error {
	if family.skipKindGate || kind == fakeKindTransfer {
		return nil
	}

	return fmt.Errorf("%w: %q", chain.ErrKindUnsupported, kind)
}

// admittedRefs is the fake family's network table: the fixture's two
// references by default, or the narrowed set a test substituted.
func (family fakeFamily) admittedRefs() []string {
	if family.refs == nil {
		return []string{fakeMainnetRef, fakeTestnet3Ref}
	}

	return family.refs
}

// fakeParams is the fake family's own concrete Params type -- the one its
// NewIntent type-asserts, and everything else is foreign.
type fakeParams struct {
	To        string
	AmountSat uint64
}

func (fakeParams) Family() protocol.Family   { return protocol.FamilyBitcoin }
func (fakeParams) Kind() protocol.IntentKind { return fakeKindTransfer }
func (fakeParams) Form() chain.Form          { return chain.FormTransaction }

// wrongIDFamily reports an id the fixture's format does not belong to.
type wrongIDFamily struct {
	fakeFamily
}

func (wrongIDFamily) ID() protocol.Family { return protocol.FamilyEVM }

// fakeDigest is the fake family's message: the SHA-256 of the payload.
func fakeDigest(p []byte) []byte {
	sum := sha256.Sum256(p)

	return sum[:]
}

// fakeSignature is the fake family's deterministic signature over one
// message: the digest of the digest. Assemble recomputes it, so a fixture
// carrying anything else is refused with chain.ErrAssemblyFailed.
func fakeSignature(message []byte) []byte {
	return fakeDigest(fakeDigest(message))
}

// fakeAddress is the fake family's deterministic derivation.
func fakeAddress(pub []byte) string {
	return "fake:" + hex.EncodeToString(fakeDigest(pub))
}

func fakeEncode(gid string, p fakeParams) []byte {
	return []byte(strings.Join([]string{fakeVersion, gid, p.To, strconv.FormatUint(p.AmountSat, 10)}, "\x00"))
}

// fakeRecord is one decoded fake payload: what NewIntent wrote and what
// Prepare, View and Assemble each read back.
type fakeRecord struct {
	gid       string
	to        string
	amountSat uint64
}

func fakeDecode(payload []byte) (fakeRecord, error) {
	parts := strings.Split(string(payload), "\x00")
	if len(parts) != 4 || parts[0] != fakeVersion {
		return fakeRecord{}, fmt.Errorf("%w: payload is not a %q record", chain.ErrIntentInvalid, fakeVersion)
	}

	amountSat, err := strconv.ParseUint(parts[3], 10, 64)
	if err != nil {
		return fakeRecord{}, fmt.Errorf("%w: reading the amount: %w", chain.ErrIntentInvalid, err)
	}

	return fakeRecord{gid: parts[1], to: parts[2], amountSat: amountSat}, nil
}

// conformingFixture assembles the fixture the green run drives Run with:
// values the fake family itself derives, so the fixture and the family
// cannot drift apart, and the negative cases below get their wrong values
// by mutating this one.
func conformingFixture(t *testing.T, family fakeFamily) Fixture {
	t.Helper()

	pub, err := hex.DecodeString(fixturePublicKeyHex)
	require.NoError(t, err)

	acc, err := chain.NewAccount(protocol.AddressFormatP2WPKH, pub)
	require.NoError(t, err)

	params := fakeParams{To: "fakebip122destination", AmountSat: 42000}

	intent, err := family.NewIntent(fakeChainGID, params)
	require.NoError(t, err)

	plan, err := family.Prepare(acc, intent)
	require.NoError(t, err)

	sigs := make([]chain.Signature, len(plan.Requests))
	for i, request := range plan.Requests {
		sigs[i] = chain.Signature{Index: request.Index, Value: fakeSignature(request.Message)}
	}

	return Fixture{
		Format:               protocol.AddressFormatP2WPKH,
		PublicKey:            pub,
		Address:              fakeAddress(pub),
		ChainGID:             fakeChainGID,
		ForeignGID:           "eip155:11155111",
		Params:               params,
		ForeignParams:        ForeignParams(),
		PayloadBindsChainGID: true, // the fake encodes the network into the payload and re-checks it in Prepare
		Signatures:           sigs,
		RawTx:                bytes.Clone(intent.Payload),
	}
}

// cloneFixture deep-copies the byte-carrying fields, so a table case's
// mutation never reaches the case that runs beside it.
func cloneFixture(fixture Fixture) Fixture {
	out := fixture
	out.PublicKey = bytes.Clone(fixture.PublicKey)
	out.RawTx = bytes.Clone(fixture.RawTx)
	out.Signatures = make([]chain.Signature, len(fixture.Signatures))
	for i, sig := range fixture.Signatures {
		out.Signatures[i] = chain.Signature{Index: sig.Index, Value: bytes.Clone(sig.Value)}
	}

	return out
}

// TestRunPassesForAConformingFamily is the green half of the self-test:
// every check runs against a family that satisfies it, RawTx pins the
// golden bytes, and the whole run comes back green.
func TestRunPassesForAConformingFamily(t *testing.T) {
	t.Parallel()

	family := fakeFamily{}

	Run(t, family, conformingFixture(t, family))
}

// TestRunSkipsTheSwappedGIDSubtestForASingleNetworkFormat pins the single
// skip path end to end: with the payload binding armed, a format admitting
// exactly one chain id cannot stage a payload-vs-wrapper disagreement, the
// swapped-gid check reports errNotApplicable, and Run turns that into a
// skip instead of a failure -- so the run stays green.
func TestRunSkipsTheSwappedGIDSubtestForASingleNetworkFormat(t *testing.T) {
	t.Parallel()

	family := fakeFamily{refs: []string{fakeMainnetRef}}

	Run(t, family, conformingFixture(t, family))
}

// TestSwappedGIDCheckDemandsAdmissionWhenThePayloadDoesNotBind pins the
// gate-A semantics of the check: a fixture whose payload carries no chain
// id -- tron raw_data, bitcoin's BIP-143 sighash -- stages the forged
// wrapper with the fixture's ForeignGID and demands the family's own
// network admission (chain.ErrChainGIDUnsupported), not a skip. The fake
// here carries exactly that defense and nothing else, so the check passing
// proves the admission door alone satisfies the kit.
func TestSwappedGIDCheckDemandsAdmissionWhenThePayloadDoesNotBind(t *testing.T) {
	t.Parallel()

	family := fakeFamily{admitNetworkInPrepare: true}
	fixture := conformingFixture(t, family)
	fixture.PayloadBindsChainGID = false

	require.NoError(t, checkPrepareSwappedChainGID(family, fixture))

	Run(t, family, fixture)
}

// TestSwappedGIDCheckStillRefusesTheForgedWrapperSentinel: a family whose
// only defense is network admission but whose fixture declares the payload
// binding must fail the check -- the flag names the mechanism, so the
// staged swap stays inside the admitted set where the admission cannot see
// it, and the missing payload comparison lets the forgery through. The
// failure names the sentinel the family should have answered with.
func TestSwappedGIDCheckStillRefusesTheForgedWrapperSentinel(t *testing.T) {
	t.Parallel()

	family := fakeFamily{admitNetworkInPrepare: true, skipPayloadNetworkCheck: true}
	fixture := conformingFixture(t, family)
	fixture.PayloadBindsChainGID = true

	err := checkPrepareSwappedChainGID(family, fixture)
	require.ErrorIs(t, err, errSwappedChainGID)
	require.ErrorContains(t, err, chain.ErrIntentInvalid.Error())
}

// TestCheckForeignParamsFailsForAFamilyThatAcceptsThem is the red half of
// the self-test: a family that lost its params closure makes
// checkForeignParams fail, naming the family whose params got accepted.
func TestCheckForeignParamsFailsForAFamilyThatAcceptsThem(t *testing.T) {
	t.Parallel()

	family := fakeFamily{acceptForeignParams: true}

	err := checkForeignParams(family, conformingFixture(t, family))
	require.Error(t, err)
	require.ErrorContains(t, err, `family "chaintest"`)
}

// TestCheckForeignParamsPassesForAConformingFamily: the same check against
// the unmutated family, so the red result above is the violation's and not
// the check's.
func TestCheckForeignParamsPassesForAConformingFamily(t *testing.T) {
	t.Parallel()

	family := fakeFamily{}

	require.NoError(t, checkForeignParams(family, conformingFixture(t, family)))
}

// TestForeignParamsBelongsToNoVocabularyFamily pins the stand-in itself:
// it names a family outside the protocol vocabulary, and it answers the
// accessors the seam reads.
func TestForeignParamsBelongsToNoVocabularyFamily(t *testing.T) {
	t.Parallel()

	params := ForeignParams()

	require.Equal(t, protocol.Family("chaintest"), params.Family())
	require.Equal(t, protocol.IntentKind("transfer"), params.Kind())

	_, declared := protocol.FamilyOf(protocol.AddressFormatP2WPKH)
	require.NotEqual(t, params.Family(), declared)
}

// TestCheckViewFailsWhenDigestsDoNotMatchPrepare is the red half of the
// self-test for checkView: a family whose View reports a digest that does
// not match the plan Prepare built for the same intent makes the check
// fail with errView -- the disagreement a manager approving View's digests
// would never see.
func TestCheckViewFailsWhenDigestsDoNotMatchPrepare(t *testing.T) {
	t.Parallel()

	good := fakeFamily{}
	fixture := conformingFixture(t, good)

	err := checkView(wrongViewFamily{fakeFamily: good}, fixture)
	require.ErrorIs(t, err, errView)
}

// TestCheckViewPassesForAConformingFamily: the same check against the
// unmutated family, so the red result above is the violation's and not the
// check's.
func TestCheckViewPassesForAConformingFamily(t *testing.T) {
	t.Parallel()

	family := fakeFamily{}

	require.NoError(t, checkView(family, conformingFixture(t, family)))
}

// TestCheckActionsFailsForAFamilyThatAcceptsAKindOutsideActions is the red
// half of the self-test for checkActions: a family whose NewIntent accepts
// a kind Actions() does not declare -- ForeignKind, unset here, so the
// kit's own default applies -- makes the check fail with errActions.
func TestCheckActionsFailsForAFamilyThatAcceptsAKindOutsideActions(t *testing.T) {
	t.Parallel()

	good := fakeFamily{}
	fixture := conformingFixture(t, good)

	err := checkActions(acceptsAnyKindFamily{fakeFamily: good}, fixture)
	require.ErrorIs(t, err, errActions)
}

// TestCheckActionsPassesForAConformingFamily: the same check against the
// unmutated family, so the red result above is the violation's and not the
// check's.
func TestCheckActionsPassesForAConformingFamily(t *testing.T) {
	t.Parallel()

	family := fakeFamily{}

	require.NoError(t, checkActions(family, conformingFixture(t, family)))
}

// TestChecksCatchBrokenFixturesAndMutantFamilies proves the checks detect
// and not merely execute: each case mutates one thing -- the fixture or
// the family -- and demands the named check refuse it.
func TestChecksCatchBrokenFixturesAndMutantFamilies(t *testing.T) {
	t.Parallel()

	good := fakeFamily{}
	base := conformingFixture(t, good)

	cases := []struct {
		name   string
		family chain.Family
		fix    func(fixture *Fixture)
		check  func(chain.Family, Fixture) error
		want   error
	}{
		{
			name:   "an id that is not the format's family fails the identity check",
			family: wrongIDFamily{fakeFamily: fakeFamily{}},
			fix:    func(_ *Fixture) {},
			check:  checkIdentity,
			want:   errIdentity,
		},
		{
			name:   "a wrong expected address fails the derive check",
			family: fakeFamily{},
			fix:    func(fixture *Fixture) { fixture.Address = "fake:not-the-address" },
			check:  checkDeriveAddress,
			want:   errDeriveAddress,
		},
		{
			name:   "a family that skips the payload network check fails the forged-wrapper check",
			family: fakeFamily{skipPayloadNetworkCheck: true},
			fix:    func(_ *Fixture) {},
			check:  checkPrepareSwappedChainGID,
			want:   errSwappedChainGID,
		},
		{
			// The gate-A case: a family with NO network defense -- no payload
			// comparison, no network admission -- used to pass the kit green
			// through the payload-does-not-bind skip. Now the forged wrapper
			// is staged and the refusal is demanded.
			name:   "a family with no network defense fails the forged-wrapper check when the payload binds nothing",
			family: fakeFamily{skipPayloadNetworkCheck: true},
			fix:    func(fixture *Fixture) { fixture.PayloadBindsChainGID = false },
			check:  checkPrepareSwappedChainGID,
			want:   errSwappedChainGID,
		},
		{
			// The family has the admission door but declared the payload
			// binding: the staged swap stays inside the admitted set, the
			// admission cannot see it, and the missing payload comparison
			// lets a signature over one admitted network travel under
			// another's name.
			name:   "a family whose only defense is network admission fails the check its fixture declared for the payload door",
			family: fakeFamily{admitNetworkInPrepare: true, skipPayloadNetworkCheck: true},
			fix:    func(_ *Fixture) {},
			check:  checkPrepareSwappedChainGID,
			want:   errSwappedChainGID,
		},
		{
			name:   "a corrupted signature fails the assemble check",
			family: fakeFamily{},
			fix:    func(fixture *Fixture) { fixture.Signatures[0].Value[0] ^= 0xFF },
			check:  checkAssembleSignatures,
			want:   errAssemble,
		},
		{
			name:   "golden bytes that do not match fail the assemble check",
			family: fakeFamily{},
			fix:    func(fixture *Fixture) { fixture.RawTx = []byte("not the raw transaction") },
			check:  checkAssembleSignatures,
			want:   errAssemble,
		},
		{
			name:   "an empty plan fails the plan check",
			family: emptyPlanFamily{fakeFamily: fakeFamily{}},
			fix:    func(_ *Fixture) {},
			check:  checkPreparePlan,
			want:   errPlanShape,
		},
		{
			name:   "a nil fixture Params fails the fixture check",
			family: fakeFamily{},
			fix:    func(fixture *Fixture) { fixture.Params = nil },
			check:  checkFixture,
			want:   errFixture,
		},
		{
			name:   "a ChainGID the family does not admit fails the fixture check",
			family: fakeFamily{},
			fix:    func(fixture *Fixture) { fixture.ChainGID = "eip155:11155111" },
			check:  checkFixture,
			want:   errFixture,
		},
		{
			name:   "a ForeignGID the family admits fails the fixture check",
			family: fakeFamily{},
			fix:    func(fixture *Fixture) { fixture.ForeignGID = fakeNamespace + ":" + fakeTestnet3Ref },
			check:  checkFixture,
			want:   errFixture,
		},
		{
			name:   "a family that assembles with no signatures fails the empty-set check",
			family: blindAssembleFamily{fakeFamily: fakeFamily{}},
			fix:    func(_ *Fixture) {},
			check:  checkAssembleEmptySignatures,
			want:   errCoverage,
		},
		{
			// The manager's half of the seam's form promise: Params.Form
			// states before NewIntent runs what the assembled bytes will
			// be, and a View claiming otherwise sends a manager to the
			// wrong decision about what to do with them.
			name:   "a view whose form contradicts the params fails the view check",
			family: wrongViewFormFamily{fakeFamily: fakeFamily{}},
			fix:    func(_ *Fixture) {},
			check:  checkView,
			want:   errView,
		},
		{
			// View.Body is opaque bytes the signer application parses. A
			// body that is not JSON at all reaches the confirmation screen
			// as nothing a manager can read.
			name:   "a view body that is not JSON fails the view check",
			family: invalidViewBodyFamily{fakeFamily: fakeFamily{}},
			fix:    func(_ *Fixture) {},
			check:  checkView,
			want:   errView,
		},
		{
			// The far end of the same promise: a family showing
			// FormTransaction and assembling an ingredient would have the
			// caller broadcast a codec a sponsor's envelope was meant to
			// consume.
			name:   "an assembled form that contradicts the params fails the assemble check",
			family: wrongAssembledFormFamily{fakeFamily: fakeFamily{}},
			fix:    func(_ *Fixture) {},
			check:  checkAssembleSignatures,
			want:   errAssemble,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fixture := cloneFixture(base)
			tc.fix(&fixture)

			// The sentinel, not merely an error: a check that failed for
			// its neighbour's reason would otherwise read as a pass here.
			require.ErrorIs(t, tc.check(tc.family, fixture), tc.want)
		})
	}
}

// TestAssembleCheckSkipsTheByteCheckWithoutGoldenBytes: a fixture with no
// RawTx assembles on the TxID half alone, and the nil branch stays nil.
func TestAssembleCheckSkipsTheByteCheckWithoutGoldenBytes(t *testing.T) {
	t.Parallel()

	family := fakeFamily{}
	fixture := conformingFixture(t, family)
	fixture.RawTx = nil

	require.NoError(t, checkAssembleSignatures(family, fixture))
}

// emptyPlanFamily prepares a plan with no requests, which the plan check
// must refuse whatever its indexes would have been.
type emptyPlanFamily struct {
	fakeFamily
}

func (family emptyPlanFamily) Prepare(acc chain.Account, i chain.Intent) (chain.SigningPlan, error) {
	plan, err := family.fakeFamily.Prepare(acc, i)
	if err != nil {
		return chain.SigningPlan{}, err
	}

	plan.Requests = nil

	return plan, nil
}

// blindAssembleFamily never looks at the signature set, which is exactly
// the assembly the empty-set check exists to stop.
type blindAssembleFamily struct {
	fakeFamily
}

func (family blindAssembleFamily) Assemble(
	i chain.Intent,
	plan chain.SigningPlan,
	_ []chain.Signature,
) (chain.Assembled, error) {
	good := []chain.Signature{{Index: fakeRequestIndex, Value: fakeSignature(fakeDigest(i.Payload))}}

	return family.fakeFamily.Assemble(i, plan, good)
}

// wrongViewFamily answers View with a digest that does not match the plan
// Prepare built for the same intent -- the mismatch checkView exists to
// catch, since a manager who approves View's digests must be approving
// exactly what Prepare will go on to sign.
type wrongViewFamily struct {
	fakeFamily
}

func (family wrongViewFamily) View(acc chain.Account, i chain.Intent) (chain.View, error) {
	view, err := family.fakeFamily.View(acc, i)
	if err != nil {
		return chain.View{}, err
	}

	view.Digests[0] = fakeDigest([]byte("not the plan's message"))

	return view, nil
}

// acceptsAnyKindFamily accepts a kind outside Actions() from NewIntent --
// the violation checkActions exists to catch: a family whose menu names
// fewer kinds than NewIntent actually admits.
type acceptsAnyKindFamily struct {
	fakeFamily
}

func (acceptsAnyKindFamily) NewIntent(chainGID string, p chain.Params) (chain.Intent, error) {
	if chain.NilParams(p) {
		return chain.Intent{}, chain.ErrParamsForeign
	}

	return chain.Intent{ChainGID: chainGID, Kind: p.Kind(), Payload: []byte("accepts-anything")}, nil
}

// TestNilParamsAreRefusedByTheFakeAndNamedByTheKit: a nil chain.Params is
// refused by the fake the way a real family refuses it, and the kit's own
// fixture guard keeps such a value out of a fixture in the first place.
// The typed-nil half of the same question is checkNilParams' (below).
func TestNilParamsAreRefusedByTheFakeAndNamedByTheKit(t *testing.T) {
	t.Parallel()

	family := fakeFamily{}

	_, err := family.NewIntent(fakeChainGID, nil)
	require.ErrorIs(t, err, chain.ErrParamsForeign)

	fixture := conformingFixture(t, family)
	fixture.ForeignParams = nil

	require.Error(t, checkFixture(family, fixture))
}

// bareNilGuardFamily guards its params with a bare `p == nil` -- the hole
// checkNilParams exists to catch. A typed nil pointer is not a nil
// interface, so it walks past the guard and the accessor on the next line
// dereferences nothing.
type bareNilGuardFamily struct {
	fakeFamily
}

func (family bareNilGuardFamily) NewIntent(chainGID string, p chain.Params) (chain.Intent, error) {
	if p == nil {
		return chain.Intent{}, chain.ErrParamsForeign
	}

	// The dereference chain.NilParams is what prevents: fakeParams declares
	// value receivers, so this line panics for a (*fakeParams)(nil).
	_ = p.Family()

	return family.fakeFamily.NewIntent(chainGID, p)
}

// TestCheckNilParamsFailsForAFamilyGuardingOnlyTheNilInterface is the red
// half of the self-test for checkNilParams: the check must come back with
// errNilParams -- naming the invariant -- rather than letting the family's
// panic escape and take the test binary down, which is what the recover
// inside the check is for.
func TestCheckNilParamsFailsForAFamilyGuardingOnlyTheNilInterface(t *testing.T) {
	t.Parallel()

	good := fakeFamily{}
	fixture := conformingFixture(t, good)

	var err error

	require.NotPanics(t, func() {
		err = checkNilParams(bareNilGuardFamily{fakeFamily: good}, fixture)
	}, "the check must absorb the family's panic and report it")

	require.ErrorIs(t, err, errNilParams)
}

// TestCheckNilParamsPassesForAConformingFamily: the same check against the
// unmutated family, so the red result above is the violation's and not the
// check's.
func TestCheckNilParamsPassesForAConformingFamily(t *testing.T) {
	t.Parallel()

	family := fakeFamily{}

	require.NoError(t, checkNilParams(family, conformingFixture(t, family)))
}

// TestCheckUndeclaredKindFailsForAFamilyThatIgnoresTheWrapperKind is the
// red half of the self-test for checkUndeclaredKindAtEntryPoints: a family
// whose Prepare, View and Assemble read the payload without ever consulting
// the wrapper's Kind passes checkActions -- its NewIntent still refuses --
// and fails here, which is the whole point of asking the question at the
// doors a hub's own intents arrive through.
func TestCheckUndeclaredKindFailsForAFamilyThatIgnoresTheWrapperKind(t *testing.T) {
	t.Parallel()

	good := fakeFamily{}
	mutant := fakeFamily{skipKindGate: true}
	fixture := conformingFixture(t, good)

	require.NoError(t, checkActions(mutant, fixture),
		"the mutant must pass the constructor check; only the entry-point check may catch it")

	err := checkUndeclaredKindAtEntryPoints(mutant, fixture)
	require.ErrorIs(t, err, errEntryPointKind)
	require.ErrorContains(t, err, "Prepare")
}

// TestCheckUndeclaredKindPassesForAConformingFamily: the same check against
// the unmutated family, so the red result above is the violation's and not
// the check's.
func TestCheckUndeclaredKindPassesForAConformingFamily(t *testing.T) {
	t.Parallel()

	family := fakeFamily{}

	require.NoError(t, checkUndeclaredKindAtEntryPoints(family, conformingFixture(t, family)))
}

// wrongViewFormFamily reports a form its own params never declared: the
// manager-facing half of the seam's form promise, broken.
type wrongViewFormFamily struct {
	fakeFamily
}

func (family wrongViewFormFamily) View(acc chain.Account, i chain.Intent) (chain.View, error) {
	view, err := family.fakeFamily.View(acc, i)
	if err != nil {
		return chain.View{}, err
	}

	view.Form = chain.FormIngredient

	return view, nil
}

// invalidViewBodyFamily answers with a Body the signer application could
// not parse at all. The kit checks only that it is well-formed JSON -- the
// shape for a given kind is the family's own tests' job -- and this is the
// mutant that proves even that much is checked.
type invalidViewBodyFamily struct {
	fakeFamily
}

func (family invalidViewBodyFamily) View(acc chain.Account, i chain.Intent) (chain.View, error) {
	view, err := family.fakeFamily.View(acc, i)
	if err != nil {
		return chain.View{}, err
	}

	view.Body = []byte(`{"to": `)

	return view, nil
}

// wrongAssembledFormFamily assembles bytes under a form its own params
// never declared -- the far end of the promise wrongViewFormFamily breaks
// at the near end.
type wrongAssembledFormFamily struct {
	fakeFamily
}

func (family wrongAssembledFormFamily) Assemble(i chain.Intent, plan chain.SigningPlan,
	sigs []chain.Signature) (chain.Assembled, error) {
	assembled, err := family.fakeFamily.Assemble(i, plan, sigs)
	if err != nil {
		return chain.Assembled{}, err
	}

	assembled.Form = chain.FormIngredient

	return assembled, nil
}
