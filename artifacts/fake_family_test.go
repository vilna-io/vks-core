package artifacts_test

import (
	"encoding/hex"
	"fmt"
	"testing"

	"go.uber.org/goleak"
	"golang.org/x/crypto/sha3"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// evmAddressStub is a package-local chain.Family stand-in for
// protocol.FamilyEVM, placed into the chain.Set every verify in this package
// builds.
//
// Before this repository split chain/evm out of the root module,
// certificate_test.go imported it directly so AccountCertificate.Verify's
// check 7 ("address derives from public key") could derive a real address
// offline. chain/evm is now a separate, downstream Go module that requires
// this module -- artifacts importing it back would create the require
// cycle the module split exists to avoid (chain/evm's own go.mod requires
// this module, at a tag; the reverse requirement would cycle). So
// artifacts' own tests can no longer reach the production implementation
// at all, and something still has to sit in the set under
// protocol.FamilyEVM for every certificate fixture built in this package:
// the demo account manifest's address format is `evm`, so every
// well-formed certificate this file builds derives an EVM address.
//
// This stub reproduces chain/evm/address.go's derivation exactly --
// Keccak-256 of the uncompressed public key's 64 non-prefix bytes, then
// EIP-55 mixed-case checksumming -- rather than returning a fixed string,
// because several tests depend on check 7 genuinely distinguishing one key
// from another -- the self-consistent key-and-address swap of check 10 most
// of all: a stub that always answered demoAddress regardless of input would
// make those tests pass for the wrong reason. It introduces no new dependency --
// golang.org/x/crypto is already a direct requirement of this module's
// go.mod -- and needs no CGO or go-ethereum.
//
// What this stub does NOT do is prove chain/evm's own production code is
// correct, or that it is wired correctly into AccountCertificate.Verify: that
// integration is what chain/evm/certificate_evm_test.go proves instead,
// against the real production family, in the submodule where
// artifacts can be imported forward.
type evmAddressStub struct{}

func (evmAddressStub) ID() protocol.Family { return protocol.FamilyEVM }

// Actions is empty: no certificate test in this package drives a family far
// enough to need a real action catalogue.
func (evmAddressStub) Actions() []protocol.IntentKind { return nil }

func (evmAddressStub) Networks(f protocol.AddressFormat) (chain.NetworkSet, bool) {
	if f != protocol.AddressFormatEVM {
		return chain.NetworkSet{}, false
	}

	return chain.NetworkSet{Namespace: "eip155"}, true
}

func (evmAddressStub) DeriveAddress(acc chain.Account) (string, error) {
	if acc.Format != protocol.AddressFormatEVM {
		return "", chain.ErrUnsupportedAddressFormat
	}

	curve, ok := protocol.CurveOf(acc.Suite)
	if !ok || curve != protocol.CurveSecp256k1 {
		return "", chain.ErrSuiteMismatch
	}

	return evmChecksumAddress(acc.PublicKey)
}

// NewIntent: no certificate test in this package builds an EVM intent, only
// derives addresses for check 7. The stub keeps the method so it satisfies
// chain.Family on the new seam.
func (evmAddressStub) NewIntent(string, chain.Params) (chain.Intent, error) {
	return chain.Intent{}, errEVMStubNotImplemented
}

// Deadline: EVM imposes no network deadline of its own.
func (evmAddressStub) Deadline(chain.Intent, int64) (int64, bool) { return 0, false }

// errEVMStubNotImplemented is returned by every method this test binary
// never calls: no certificate test in this package prepares, views or
// assembles an EVM transaction, only derives addresses for check 7.
var errEVMStubNotImplemented = fmt.Errorf(
	"%w: evmAddressStub implements DeriveAddress only", artifacts.ErrUnsupported)

func (evmAddressStub) Prepare(chain.Account, chain.Intent) (chain.SigningPlan, error) {
	return chain.SigningPlan{}, errEVMStubNotImplemented
}

func (evmAddressStub) View(chain.Account, chain.Intent) (chain.View, error) {
	return chain.View{}, errEVMStubNotImplemented
}

func (evmAddressStub) Assemble(chain.Intent, chain.SigningPlan, []chain.Signature) (chain.Assembled, error) {
	return chain.Assembled{}, errEVMStubNotImplemented
}

// derivingStub is an evmAddressStub whose derivation answers one fixed
// address, so a test controls what check 7 compares the certificate against
// instead of what the key really derives to.
type derivingStub struct {
	evmAddressStub

	address string
}

func (s derivingStub) DeriveAddress(chain.Account) (string, error) { return s.address, nil }

// setEntry pairs a family with the value a test's chain.Set carries under
// it. setOf builds a Set from entries by assignment: a Set literal keyed by
// protocol.Family has to name every family to pass the exhaustive linter's
// map mode -- the property that makes an incomplete literal a red lint at a
// composition root -- and these tests build incomplete sets on purpose.
type setEntry struct {
	family protocol.Family
	value  chain.Family
}

func setOf(entries ...setEntry) chain.Set {
	s := make(chain.Set, len(entries))
	for _, e := range entries {
		s[e.family] = e.value
	}

	return s
}

// verifySet is the chain set every verify in this package runs with: one
// fake EVM family, the only family any fixture here names.
func verifySet() chain.Set {
	return setOf(setEntry{protocol.FamilyEVM, evmAddressStub{}})
}

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

// evmChecksumAddress derives the EIP-55 checksummed address for a 65-byte
// uncompressed SEC1 secp256k1 public key. A byte-for-byte copy of
// chain/evm/address.go's fromSEC1, duplicated rather than imported for the
// reason evmAddressStub's own doc comment explains.
func evmChecksumAddress(pub []byte) (string, error) {
	if len(pub) != 65 || pub[0] != 0x04 {
		return "", fmt.Errorf(
			"%w: "+"want 65-byte uncompressed SEC1 key with 0x04 prefix, got %d bytes", artifacts.ErrInvalid, len(pub))
	}

	h := sha3.NewLegacyKeccak256()
	h.Write(pub[1:])
	raw := h.Sum(nil)[12:]

	return evmChecksum(hex.EncodeToString(raw)), nil
}

// evmChecksum applies EIP-55 mixed-case checksumming to a lowercase hex
// address without the 0x prefix. A byte-for-byte copy of
// chain/evm/address.go's checksum.
func evmChecksum(lower string) string {
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte(lower))
	digest := hex.EncodeToString(h.Sum(nil))

	out := []byte("0x" + lower)
	for i := range len(lower) {
		if lower[i] >= '0' && lower[i] <= '9' {
			continue
		}
		if digest[i] >= '8' {
			out[i+2] = lower[i] - ('a' - 'A')
		}
	}

	return string(out)
}

func (evmAddressStub) DecodeParams(chain.Intent) (chain.Params, error) {
	return nil, chain.ErrKindUnsupported
}
