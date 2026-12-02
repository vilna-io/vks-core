// Package chaintest is the conformance kit for chain.Family
// implementations. One call --
//
//	chaintest.Run(t, evm.Family{}, chaintest.Fixture{...})
//
// -- drives a family through every invariant the seam promises: identity,
// deterministic address derivation, intent construction with its params
// closed over the family's own type, network membership, the forged-wrapper
// refusal Prepare enforces -- by the payload's own chain id where the
// payload binds one, by the family's own network admission where it does
// not --, signing-plan shape, signature coverage and verification, the
// manager's view of what Prepare will actually sign, and the honesty of
// Actions() against what NewIntent actually admits.
//
// A family's package calls Run once, from its own test file, with the
// golden values its vectors already carry. Private repeats of the same
// invariants inside family packages are deleted where the kit is adopted,
// not here.
//
// The kit lives in its own module, not the root, so the family packages
// (chain/evm, chain/tron, chain/bitcoin) can require it at a tag without
// requiring the root's working tree; its go.mod pins the root the same way
// a consumer does, and no replace ever points at a neighbour.
package chaintest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// Each check owns the sentinel naming the invariant whose breach it
// reports, and every failure wraps it: a family's CI can branch with
// errors.Is on the invariant alone, and the same sentinel idiom as the
// chain package itself holds here. errNotApplicable is the one sentinel
// that is not a breach: it marks a case the fixture cannot stage, and Run
// turns it into a skip with the reason attached, never into a pass.
var (
	errFixture         = errors.New("the fixture does not describe this family")
	errIdentity        = errors.New("the family's id does not match the fixture's format")
	errDeriveAddress   = errors.New("the family does not derive the fixture's address")
	errNewIntent       = errors.New("the family does not build an intent from its own params")
	errForeignParams   = errors.New("the family does not refuse foreign params")
	errNilParams       = errors.New("the family does not refuse params carrying no value")
	errForeignChainGID = errors.New("the family does not refuse a chain id outside its networks")
	errSwappedChainGID = errors.New("prepare does not refuse a forged wrapper chain id")
	errPlanShape       = errors.New("prepare does not return a well-formed signing plan")
	errCoverage        = errors.New("assemble does not refuse an incomplete signature set")
	errAssemble        = errors.New("assemble does not assemble the fixture's signatures")
	errView            = errors.New("view does not describe the fixture's intent with the plan's own digests")
	errActions         = errors.New("actions does not name every kind NewIntent actually admits")
	errEntryPointKind  = errors.New("a signing entry point accepts a kind the family does not declare")

	errNotApplicable = errors.New("check does not apply to this fixture")
)

// Run drives the family through the seam's invariants with nothing but the
// fixture, one behaviour-named subtest per check. Every subtest runs in
// parallel; every failure names the invariant that broke and the values
// that broke it, so a red run reads at CI speed.
//
// The checks are plain functions of (family, fixture) returning an error;
// Run only wraps them in t.Run and turns their errors into failures. That
// shape is what makes this package's own self-test honest: the negative
// cases call a check directly and require its error, which a wrapping
// t.Run would otherwise make unobservable from outside.
func Run(t *testing.T, family chain.Family, fixture Fixture) {
	t.Helper()

	checks := []struct {
		name  string
		check func(chain.Family, Fixture) error
	}{
		{"fixture is self-consistent", checkFixture},
		{"id matches the fixture's format", checkIdentity},
		{"derives the fixture's address deterministically", checkDeriveAddress},
		{"builds an intent from its own params", checkNewIntent},
		{"refuses foreign params", checkForeignParams},
		{"refuses params carrying no value", checkNilParams},
		{"refuses a chain id outside its networks", checkForeignChainGID},
		{"refuses a forged wrapper chain id at Prepare", checkPrepareSwappedChainGID},
		{"prepares at least one request with unique indexes", checkPreparePlan},
		{"refuses an incomplete signature set", checkAssembleEmptySignatures},
		{"assembles and verifies the fixture's signatures", checkAssembleSignatures},
		{"views the intent with the plan's digests", checkView},
		{"refuses a kind outside Actions()", checkActions},
		{"refuses a kind outside Actions() at Prepare, View and Assemble", checkUndeclaredKindAtEntryPoints},
	}

	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := tc.check(family, fixture)
			if errors.Is(err, errNotApplicable) {
				t.Skipf("skipping: %v", err)
			}

			require.NoError(t, err)
		})
	}
}

// checkFixture validates the fixture against the family it travels with
// before any family behaviour is pinned, so a fixture that lies fails with
// a fixture message instead of sending a family check off a cliff. Every
// field it names is one the fixture author owes the kit.
func checkFixture(family chain.Family, fixture Fixture) error {
	if _, ok := protocol.FamilyOf(fixture.Format); !ok {
		return fmt.Errorf("%w: %q is not a declared address format", errFixture, fixture.Format)
	}

	if fixture.Params == nil {
		return fmt.Errorf("%w: Params is nil", errFixture)
	}

	if fixture.ForeignParams == nil {
		return fmt.Errorf("%w: ForeignParams is nil", errFixture)
	}

	if fixture.ChainGID == "" {
		return fmt.Errorf("%w: ChainGID is empty", errFixture)
	}

	if fixture.ForeignGID == "" {
		return fmt.Errorf("%w: ForeignGID is empty", errFixture)
	}

	if len(fixture.Signatures) == 0 {
		return fmt.Errorf("%w: Signatures is empty", errFixture)
	}

	nets, ok := family.Networks(fixture.Format)
	if !ok {
		return fmt.Errorf("%w: the family declares no networks for format %q", errFixture, fixture.Format)
	}

	if !nets.Contains(fixture.ChainGID) {
		return fmt.Errorf("%w: ChainGID %q is not admitted on format %q", errFixture, fixture.ChainGID, fixture.Format)
	}

	if nets.Contains(fixture.ForeignGID) {
		return fmt.Errorf("%w: ForeignGID %q is a chain id format %q admits, want one outside Networks",
			errFixture, fixture.ForeignGID, fixture.Format)
	}

	return nil
}

// checkIdentity pins the family's ID to the format's own family in the
// protocol table: one account has one format, and the format's row is what
// names the family that serves it.
func checkIdentity(family chain.Family, fixture Fixture) error {
	want, ok := protocol.FamilyOf(fixture.Format)
	if !ok {
		return fmt.Errorf("%w: %q is not a declared address format", errIdentity, fixture.Format)
	}

	if got := family.ID(); got != want {
		return fmt.Errorf("%w: family reports %q, want %q (format %q)", errIdentity, got, want, fixture.Format)
	}

	return nil
}

// checkDeriveAddress builds the account the way every caller does -- through
// chain.NewAccount, whose refusals are part of the surface -- and pins the
// address, plus the derivation's determinism: the same account asked twice
// owes the same answer.
func checkDeriveAddress(family chain.Family, fixture Fixture) error {
	acc, err := fixtureAccount(fixture)
	if err != nil {
		return err
	}

	address, err := family.DeriveAddress(acc)
	if err != nil {
		return fmt.Errorf("%w: DeriveAddress refused the fixture's account: %w", errDeriveAddress, err)
	}

	if address != fixture.Address {
		return fmt.Errorf(
			"%w: DeriveAddress returned %q, want the fixture's %q",
			errDeriveAddress,
			address,
			fixture.Address,
		)
	}

	again, err := family.DeriveAddress(acc)
	if err != nil {
		return fmt.Errorf("%w: DeriveAddress refused the account it had already accepted: %w", errDeriveAddress, err)
	}

	if again != address {
		return fmt.Errorf("%w: the derivation is not deterministic, %q then %q for one account",
			errDeriveAddress, address, again)
	}

	return nil
}

// checkNewIntent pins the intent NewIntent owes for the fixture's own
// params on an admitted chain id: the chain id and kind carried through
// untouched, and a payload with something canonical in it for Prepare and
// Assemble to hash.
func checkNewIntent(family chain.Family, fixture Fixture) error {
	intent, err := family.NewIntent(fixture.ChainGID, fixture.Params)
	if err != nil {
		return fmt.Errorf(
			"%w: NewIntent refused the fixture's own params on %q: %w",
			errNewIntent,
			fixture.ChainGID,
			err,
		)
	}

	if intent.ChainGID != fixture.ChainGID {
		return fmt.Errorf("%w: the intent carries chain id %q, want the NewIntent argument %q",
			errNewIntent, intent.ChainGID, fixture.ChainGID)
	}

	if intent.Kind != fixture.Params.Kind() {
		return fmt.Errorf("%w: intent kind %q, want the params' %q", errNewIntent, intent.Kind, fixture.Params.Kind())
	}

	if len(intent.Payload) == 0 {
		return fmt.Errorf("%w: the intent carries an empty payload; Prepare and Assemble have nothing to hash",
			errNewIntent)
	}

	return nil
}

// checkForeignParams pins the family's one closure over its params type.
// Go has no cross-package sealed types, so the closure is NewIntent's own
// type-assert, and ErrParamsForeign is what answers anything else --
// including the vocabulary-foreign params ForeignParams() provides.
func checkForeignParams(family chain.Family, fixture Fixture) error {
	_, err := family.NewIntent(fixture.ChainGID, fixture.ForeignParams)
	if err == nil {
		return fmt.Errorf("%w: NewIntent accepted params of family %q, want %w",
			errForeignParams, fixture.ForeignParams.Family(), chain.ErrParamsForeign)
	}

	if !errors.Is(err, chain.ErrParamsForeign) {
		return fmt.Errorf("%w: NewIntent refused foreign params with %w, want %w",
			errForeignParams, err, chain.ErrParamsForeign)
	}

	return nil
}

// checkNilParams pins the refusal a bare `p == nil` inside a family cannot
// give. A Params interface holding a typed nil pointer is not a nil
// interface -- its type word is set -- so a family guarding only `p == nil`
// walks straight into a value-receiver accessor that dereferences nothing.
// The caller is owed chain.ErrParamsForeign there, the same answer any
// other value the family does not own earns: a panic at the construction
// door is not a refusal, because nothing upstream can tell it from a defect
// in the family itself. chain.NilParams is the seam's shared answer, and
// this check is what makes a family that skips it fail here rather than in
// production.
//
// Two staged values, two equivalence classes: the nil interface, and a
// typed nil pointer to the fixture's OWN params type -- built by reflection
// so the kit needs nothing from the fixture author but the params it
// already carries. The recover is the check's own contract: a family that
// panics fails the kit with a named error instead of taking the test binary
// down with it.
func checkNilParams(family chain.Family, fixture Fixture) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("%w: NewIntent panicked instead of refusing params carrying no value: %v",
				errNilParams, recovered)
		}
	}()

	if fixture.Params == nil {
		return fmt.Errorf("%w: Params is nil", errFixture)
	}

	typedNil, ok := typedNilParams(fixture)
	if !ok {
		return fmt.Errorf("%w: a pointer to %T does not implement chain.Params; no typed nil can be staged",
			errNotApplicable, fixture.Params)
	}

	for name, p := range map[string]chain.Params{"a nil interface": nil, "a typed nil pointer": typedNil} {
		_, refusal := family.NewIntent(fixture.ChainGID, p)
		if refusal == nil {
			return fmt.Errorf("%w: NewIntent accepted %s, want %w", errNilParams, name, chain.ErrParamsForeign)
		}

		if !errors.Is(refusal, chain.ErrParamsForeign) {
			return fmt.Errorf("%w: NewIntent refused %s with %w, want %w",
				errNilParams, name, refusal, chain.ErrParamsForeign)
		}
	}

	return nil
}

// typedNilParams builds a nil pointer to the fixture's own params type --
// the value a caller produces by handing a family a `var p *TransferParams`
// it never assigned. A fixture whose Params are already a pointer supplies
// the nil of that same type rather than a pointer to a pointer, which no
// family's method set would carry.
func typedNilParams(fixture Fixture) (chain.Params, bool) {
	t := reflect.TypeOf(fixture.Params)
	if t.Kind() != reflect.Pointer {
		t = reflect.PointerTo(t)
	}

	p, ok := reflect.TypeAssert[chain.Params](reflect.Zero(t))

	return p, ok
}

// checkForeignChainGID pins network membership at NewIntent: a chain id
// outside Networks(Format) -- another namespace, or another reference -- is
// refused before any payload is built.
func checkForeignChainGID(family chain.Family, fixture Fixture) error {
	_, err := family.NewIntent(fixture.ForeignGID, fixture.Params)
	if err == nil {
		return fmt.Errorf("%w: NewIntent accepted %q, a chain id the fixture names as outside Networks(%q), want %w",
			errForeignChainGID, fixture.ForeignGID, fixture.Format, chain.ErrChainGIDUnsupported)
	}

	if !errors.Is(err, chain.ErrChainGIDUnsupported) {
		return fmt.Errorf("%w: NewIntent refused %q with %w, want %w",
			errForeignChainGID, fixture.ForeignGID, err, chain.ErrChainGIDUnsupported)
	}

	return nil
}

// checkPrepareSwappedChainGID checks network isolation at Prepare. The fixture's
// PayloadBindsChainGID selects the rejection mechanism:
//
//   - true -- the payload encoding itself carries the chain id (EVM's
//     EIP-155 signing hash), so the swap is staged between two ADMITTED
//     chain ids of the format and only the payload's own comparison can
//     refuse it: chain.ErrIntentInvalid, strictly. A family that answers
//     anything else is refusing the wrapper by network admission while its
//     payload binding is dead -- exactly the case the flag exists to catch.
//   - false -- the payload carries no network field (tron raw_data, the
//     bitcoin BIP-143 sighash), so no payload comparison can refuse
//     anything and the guarantee rests on network admission: the forged
//     wrapper is staged with the fixture's ForeignGID, a chain id OUTSIDE
//     Networks(Format), and Prepare must refuse it with
//     chain.ErrChainGIDUnsupported on its own -- a direct Prepare call with
//     no Set.Resolve in front of it gets no farther.
//
// The skip (errNotApplicable) survives only where it genuinely cannot be
// helped: a payload-binding fixture whose format admits no second chain id
// stages no payload-vs-wrapper disagreement at all. A fixture whose payload
// binds nothing is never skipped: the forged wrapper is always stageable,
// and a family with neither defense now fails here instead of passing
// green.
func checkPrepareSwappedChainGID(family chain.Family, fixture Fixture) error {
	var (
		swapped string
		want    error
	)

	if fixture.PayloadBindsChainGID {
		gid, stageable := swappedChainGID(family, fixture)
		if !stageable {
			return fmt.Errorf("%w: %q admits no other chain id; no payload-vs-wrapper disagreement can be staged",
				errNotApplicable, fixture.Format)
		}

		swapped = gid
		want = chain.ErrIntentInvalid
	} else {
		swapped = fixture.ForeignGID
		want = chain.ErrChainGIDUnsupported
	}

	acc, err := fixtureAccount(fixture)
	if err != nil {
		return err
	}

	intent, err := fixtureIntent(family, fixture)
	if err != nil {
		return err
	}

	intent.ChainGID = swapped

	_, err = family.Prepare(acc, intent)
	if err == nil {
		return fmt.Errorf(
			"%w: Prepare accepted an intent whose payload was built for %q but whose wrapper says %q, want %w",
			errSwappedChainGID,
			fixture.ChainGID,
			swapped,
			want,
		)
	}

	if !errors.Is(err, want) {
		return fmt.Errorf("%w: Prepare refused the forged wrapper with %w, want %w",
			errSwappedChainGID, err, want)
	}

	return nil
}

// swappedChainGID returns a second chain id the fixture's format admits --
// the same namespace, a different reference -- and false when Networks
// names no other chain id than the fixture's own. A namespace-wide set
// (no references) admits every chain id in it, so two conventional
// references cover the fixture's own whatever it is.
func swappedChainGID(family chain.Family, fixture Fixture) (string, bool) {
	nets, ok := family.Networks(fixture.Format)
	if !ok {
		return "", false
	}

	refs := nets.References
	if len(refs) == 0 {
		refs = []string{"1", "2"}
	}

	for _, ref := range refs {
		if gid := nets.Namespace + ":" + ref; gid != fixture.ChainGID {
			return gid, true
		}
	}

	return "", false
}

// checkPreparePlan pins the plan's shape: at least one request, and no two
// requests answering the same index -- the property CheckCoverage and every
// downstream ceremony count on.
func checkPreparePlan(family chain.Family, fixture Fixture) error {
	p, err := prepareFixture(family, fixture, errPlanShape)
	if err != nil {
		return err
	}

	plan := p.plan

	if len(plan.Requests) == 0 {
		return fmt.Errorf("%w: the plan carries no signing requests", errPlanShape)
	}

	seen := make(map[int]struct{}, len(plan.Requests))
	for _, request := range plan.Requests {
		if _, dup := seen[request.Index]; dup {
			return fmt.Errorf("%w: two requests answer index %d", errPlanShape, request.Index)
		}

		seen[request.Index] = struct{}{}
	}

	return nil
}

// checkAssembleEmptySignatures pins the first thing Assemble must refuse: a
// signature set that answers none of the plan's requests.
func checkAssembleEmptySignatures(family chain.Family, fixture Fixture) error {
	p, err := prepareFixture(family, fixture, errAssemble)
	if err != nil {
		return err
	}

	_, err = family.Assemble(p.intent, p.plan, nil)
	if !errors.Is(err, chain.ErrSignatureCountMismatch) {
		return fmt.Errorf("%w: Assemble with no signatures returned %w, want %w",
			errCoverage, err, chain.ErrSignatureCountMismatch)
	}

	return nil
}

// checkAssembleSignatures drives the assembly the fixture's golden values
// promise: the signatures verify, the result carries the form the params
// declared and a TxID, and when the fixture pins RawTx the bytes match it
// exactly.
//
// The form is the seam's own promise closed at the far end: Params.Form
// states before NewIntent runs what Assemble will eventually hand back, and
// checkView already pins the manager's half of it. Without this comparison
// a family could show FormTransaction and assemble an ingredient, and the
// caller's decision about what to do with the bytes -- broadcast them, or
// hand them to a sponsor's envelope -- would rest on a claim nothing checks.
func checkAssembleSignatures(family chain.Family, fixture Fixture) error {
	p, err := prepareFixture(family, fixture, errAssemble)
	if err != nil {
		return err
	}

	assembled, err := family.Assemble(p.intent, p.plan, fixture.Signatures)
	if err != nil {
		return fmt.Errorf("%w: Assemble refused the fixture's signatures: %w", errAssemble, err)
	}

	if assembled.TxID == "" {
		return fmt.Errorf("%w: Assemble returned an empty TxID", errAssemble)
	}

	if assembled.Form != fixture.Params.Form() {
		return fmt.Errorf("%w: Assemble returned form %q, want the params' %q",
			errAssemble, assembled.Form, fixture.Params.Form())
	}

	if fixture.RawTx == nil {
		return nil
	}

	if !bytes.Equal(assembled.Raw, fixture.RawTx) {
		return fmt.Errorf("%w: Assemble returned %d bytes, want the fixture's %d golden bytes",
			errAssemble, len(assembled.Raw), len(fixture.RawTx))
	}

	return nil
}

// prepared is the ramp every check that needs a signing plan shares: the
// fixture's account, the intent its own params build, and the plan Prepare
// returns for the two. A struct rather than three results because checkView
// needs the account as well, and because a check that grows a fourth need
// adds a field instead of a signature.
type prepared struct {
	account chain.Account
	intent  chain.Intent
	plan    chain.SigningPlan
}

// prepareFixture builds that ramp. invariant is the caller's own sentinel:
// a Prepare that refuses the fixture's own intent breaches whichever check
// asked for the plan, so each still reports the invariant it owns rather
// than a shared one that would send a reader to the wrong check.
func prepareFixture(family chain.Family, fixture Fixture, invariant error) (prepared, error) {
	acc, err := fixtureAccount(fixture)
	if err != nil {
		return prepared{}, err
	}

	intent, err := fixtureIntent(family, fixture)
	if err != nil {
		return prepared{}, err
	}

	plan, err := family.Prepare(acc, intent)
	if err != nil {
		return prepared{}, fmt.Errorf("%w: Prepare refused the fixture's own intent: %w", invariant, err)
	}

	return prepared{account: acc, intent: intent, plan: plan}, nil
}

// checkView runs View under a panic guard -- what a manager reads before
// approving, so a family that panics on a valid intent fails the kit here,
// loudly -- and pins what View owes for the fixture's own intent: the kind
// and form Params itself declares, one digest per plan request in plan
// order and byte-equal to what Prepare will actually sign, and a Body that
// is at least well-formed JSON (its shape for Kind is the family's own
// tests' job, not this generic kit's).
func checkView(family chain.Family, fixture Fixture) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("%w: View panicked: %v", errView, recovered)
		}
	}()

	p, err := prepareFixture(family, fixture, errView)
	if err != nil {
		return err
	}

	view, err := family.View(p.account, p.intent)
	if err != nil {
		return fmt.Errorf("%w: View refused the fixture's own intent: %w", errView, err)
	}

	if view.Kind != fixture.Params.Kind() {
		return fmt.Errorf("%w: view reports kind %q, want the params' %q", errView, view.Kind, fixture.Params.Kind())
	}

	if view.Form != fixture.Params.Form() {
		return fmt.Errorf("%w: view reports form %q, want the params' %q", errView, view.Form, fixture.Params.Form())
	}

	err = checkViewDigests(view, p.plan)
	if err != nil {
		return err
	}

	if !json.Valid(view.Body) {
		return fmt.Errorf("%w: view body is not valid JSON", errView)
	}

	return nil
}

// checkViewDigests pins the half of checkView a manager's approval rests
// on: one digest per plan request, in plan order, byte-equal to the message
// that request will actually be answered with. A view that shows anything
// else is showing a transaction no signature commits to.
func checkViewDigests(view chain.View, plan chain.SigningPlan) error {
	if len(view.Digests) != len(plan.Requests) {
		return fmt.Errorf("%w: view carries %d digests, want the plan's %d",
			errView, len(view.Digests), len(plan.Requests))
	}

	for i, request := range plan.Requests {
		if !bytes.Equal(view.Digests[i], request.Message) {
			return fmt.Errorf("%w: digest %d does not match the plan's request %d message",
				errView, i, request.Index)
		}
	}

	return nil
}

// checkActions pins Actions() as the honest catalogue NewIntent actually
// admits, in both directions: the fixture's own kind must be declared, and
// a kind Actions() does NOT declare must be refused with
// chain.ErrKindUnsupported specifically -- not merely refused, and not
// chain.ErrParamsForeign, which is why the staged params carry the
// fixture's own family (foreignKindParams) rather than reusing
// ForeignParams(): a foreign family would let NewIntent's type-assert
// refuse it before Kind is ever read, proving nothing about Actions().
func checkActions(family chain.Family, fixture Fixture) error {
	if !slices.Contains(family.Actions(), fixture.Params.Kind()) {
		return fmt.Errorf("%w: Actions() does not declare the fixture's own kind %q",
			errActions, fixture.Params.Kind())
	}

	kind := fixture.foreignKind()

	params := foreignKindParams{family: fixture.Params.Family(), kind: kind}

	_, err := family.NewIntent(fixture.ChainGID, params)
	if err == nil {
		return fmt.Errorf("%w: NewIntent accepted kind %q, which Actions() does not declare, want %w",
			errActions, kind, chain.ErrKindUnsupported)
	}

	if !errors.Is(err, chain.ErrKindUnsupported) {
		return fmt.Errorf("%w: NewIntent refused kind %q with %w, want %w",
			errActions, kind, err, chain.ErrKindUnsupported)
	}

	return nil
}

// checkUndeclaredKindAtEntryPoints pins Actions() at the doors a hub's own
// values actually arrive through. checkActions above proves the catalogue
// against the constructor, but a chain.Intent is a struct: nothing stops a
// hub -- or a hostile one -- from handing Prepare, View or Assemble a
// wrapper whose Kind the family never declared, without NewIntent ever
// running. Each of the three must refuse it with chain.ErrKindUnsupported
// specifically, and refuse it BEFORE the payload is decoded: the payload
// under an undeclared kind is bytes the family has no shape for, and a
// decode error would name the wrong problem -- and, worse, would mean the
// kind gate is not what is standing there.
//
// The intent is the fixture's own, valid in every other respect, with only
// Kind replaced: the account, the plan and the signatures all belong to it,
// so nothing but the kind can be what earns the refusal. The recover is the
// same contract checkView carries: a family that panics on a hostile
// wrapper fails the kit by name instead of taking the test binary down.
func checkUndeclaredKindAtEntryPoints(family chain.Family, fixture Fixture) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("%w: an entry point panicked on an undeclared kind: %v", errEntryPointKind, recovered)
		}
	}()

	p, err := prepareFixture(family, fixture, errEntryPointKind)
	if err != nil {
		return err
	}

	forged := p.intent
	forged.Kind = fixture.foreignKind()

	_, prepareRefusal := family.Prepare(p.account, forged)
	_, viewRefusal := family.View(p.account, forged)
	_, assembleRefusal := family.Assemble(forged, p.plan, fixture.Signatures)

	entryPoints := []struct {
		name    string
		refusal error
	}{
		{"Prepare", prepareRefusal},
		{"View", viewRefusal},
		{"Assemble", assembleRefusal},
	}

	for _, entryPoint := range entryPoints {
		if entryPoint.refusal == nil {
			return fmt.Errorf("%w: %s accepted an intent carrying kind %q, want %w",
				errEntryPointKind, entryPoint.name, forged.Kind, chain.ErrKindUnsupported)
		}

		if !errors.Is(entryPoint.refusal, chain.ErrKindUnsupported) {
			return fmt.Errorf("%w: %s refused kind %q with %w, want %w",
				errEntryPointKind, entryPoint.name, forged.Kind, entryPoint.refusal, chain.ErrKindUnsupported)
		}
	}

	return nil
}

// fixtureAccount builds the fixture's account the way every caller does.
func fixtureAccount(fixture Fixture) (chain.Account, error) {
	acc, err := chain.NewAccount(fixture.Format, fixture.PublicKey)
	if err != nil {
		return chain.Account{}, fmt.Errorf("building the fixture's account: %w", err)
	}

	return acc, nil
}

// fixtureIntent builds the fixture's valid intent the way every caller
// does: through the family's own NewIntent.
func fixtureIntent(family chain.Family, fixture Fixture) (chain.Intent, error) {
	intent, err := family.NewIntent(fixture.ChainGID, fixture.Params)
	if err != nil {
		return chain.Intent{}, fmt.Errorf("building the fixture's intent on %q: %w", fixture.ChainGID, err)
	}

	return intent, nil
}
