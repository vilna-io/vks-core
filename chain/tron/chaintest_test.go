package tron_test

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"testing"

	"github.com/btcsuite/btcd/btcutil/base58"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/fbsobreira/gotron-sdk/pkg/proto/core"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chaintest"
	"github.com/vilna-io/vks-core/protocol"
	"golang.org/x/crypto/sha3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/vilna-io/vks-core/chain/tron"
)

// This file runs the published conformance kit (chaintest.Run) against the
// real family. Every fixture value comes from the module's own vectors --
// tron_address.json for the account, view.json for the transfer -- so the
// kit drives the same transaction the package's own reproduction tests pin,
// and nothing here restates a golden value by hand.

// TestTronConformsToTheSeam is the one-call proof that the family satisfies
// every invariant the chain seam promises: identity, address derivation,
// intent construction with its params closed over TransferParams, network
// admission against the enumerated tron references, the forged-wrapper
// refusal at Prepare, signing-plan shape, signature coverage and
// verification, the manager's view of what Prepare will actually sign, and
// the honesty of Actions() against what NewIntent actually admits. The
// forged-wrapper check stages the fixture's ForeignGID -- tron raw_data
// carries no chain id, so the payload's agreement cannot
// refuse anything -- and demands the family's own network admission
// (chain.ErrChainGIDUnsupported), which admitAccount at the rebuild path
// answers.
func TestTronConformsToTheSeam(t *testing.T) {
	t.Parallel()

	chaintest.Run(t, tron.Family{}, conformanceFixture(t))
}

// addressCase is the subset of testdata/vectors/tron_address.json the
// conformance fixture reads.
type addressCase struct {
	Name              string `json:"name"`
	PrivateKeyDecimal string `json:"private_key_decimal"`
	PublicKeyHex      string `json:"public_key_hex"`
	Address           string `json:"address"`
}

// transferCase is the subset of testdata/vectors/view.json the conformance
// fixture reads. Tx reuses view_test.go's txVector: the view vector pins
// one transaction, and both readers decode the same block.
type transferCase struct {
	Tx       txVector `json:"tx"`
	ChainGID string   `json:"chain_gid"`
}

// conformanceFixture assembles the fixture from the vectors. The transfer
// params are the view vector's own values, which carry no chain id in the
// payload by construction -- the chain id comes from the chainGID argument,
// which is exactly the construction rule the kit leans on here.
func conformanceFixture(t *testing.T) chaintest.Fixture {
	t.Helper()

	// The account: the address vector's first case, which is the generator
	// point (private key 1). The signature below is made with that same
	// private key, so the fixture guard here refuses to build anything if
	// the first case ever stops being the scalar-1 key -- a silent reorder
	// would otherwise hand every signature the wrong key and fail the kit
	// with a verification message instead of a fixture one.
	pub, addr := vectorAddressCase(t)

	// The transfer: the view vector's own values.
	chainGID, params := vectorTransferParams(t)

	// The digest: computed from raw_data this file builds directly out of
	// gotron-sdk's proto types -- the independent road, not Prepare's
	// output -- so the kit's assembly check verifies the plan against a
	// hash no code in this package produced. The signing key is the
	// account's own (scalar 1, the generator point), asserted by
	// vectorAddressCase.
	digest := independentDigest(t, pub, params)

	priv := privateKeyForScalar(t, 1)

	sigDER := dcrecdsa.Sign(priv, digest[:]).Serialize()

	// These vectors contain raw_data, not signed transactions; check only TxID.
	return chaintest.Fixture{
		Format:               protocol.AddressFormatTron,
		PublicKey:            pub,
		Address:              addr,
		ChainGID:             chainGID,
		ForeignGID:           "eip155:11155111",
		Params:               params,
		ForeignParams:        chaintest.ForeignParams(),
		Signatures:           []chain.Signature{{Index: 0, Value: sigDER}},
		PayloadBindsChainGID: false,
	}
}

// vectorAddressCase reads the address vector's first case and returns its
// public key and address. The private-key guard is the fixture's own
// honesty check: the signature the fixture carries is made with scalar 1,
// and only the generator-point case pairs that key with the account.
func vectorAddressCase(t *testing.T) ([]byte, string) {
	t.Helper()

	var file struct {
		Cases []addressCase `json:"cases"`
	}

	raw, err := os.ReadFile("testdata/vectors/tron_address.json")
	require.NoError(t, err,
		"reading tron_address.json: %v", err)

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing tron_address.json: %v", err)
	require.NotEmpty(t, file.Cases,
		"tron_address.json carries no cases")

	first := file.Cases[0]
	require.Equal(t, "1", first.PrivateKeyDecimal,
		"tron_address.json's first case must stay the generator point (private key 1): "+
			"the conformance fixture signs with that scalar")

	return mustDecodeHex(t, first.PublicKeyHex), first.Address
}

// vectorTransferParams reads the view vector and returns its chain id and
// the transfer it views, decoded into the family's own params type: the
// values enter this file only once, as the vector's own bytes.
func vectorTransferParams(t *testing.T) (string, tron.TransferParams) {
	t.Helper()

	raw, err := os.ReadFile("testdata/vectors/view.json")
	require.NoError(t, err,
		"reading view.json: %v", err)

	var file transferCase

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing view.json: %v", err)

	return file.ChainGID, tron.TransferParams(file.Tx.txIntent(t))
}

// independentDigest hashes the raw_data the fixture builds for itself: the
// owner comes from the account's key via Keccak-256, the recipient from the
// params' Base58Check string decoded straight with btcsuite's base58, and
// the TransactionRaw is assembled field by field -- the same java-tron
// shape buildRaw produces, stated here without calling it. sha256 over its
// deterministic encoding is the message the fixture's signature answers.
func independentDigest(t *testing.T, pub []byte, params tron.TransferParams) [32]byte {
	t.Helper()

	h := sha3.NewLegacyKeccak256()
	h.Write(pub[1:])
	owner := append([]byte{0x41}, h.Sum(nil)[12:]...)

	payload, version, err := base58.CheckDecode(params.To)
	require.NoError(t, err,
		"test fixture: the vector recipient does not decode: %v", err)
	require.Equal(t, byte(0x41), version,
		"test fixture: the vector recipient is not a Tron address")

	to := append([]byte{0x41}, payload...)

	parameter, err := anypb.New(&core.TransferContract{
		OwnerAddress: owner,
		ToAddress:    to,
		Amount:       int64(params.Amount),
	})
	require.NoError(t, err,
		"test fixture: encoding TransferContract: %v", err)

	raw := &core.TransactionRaw{
		RefBlockBytes: params.RefBlockBytes,
		RefBlockHash:  params.RefBlockHash,
		Expiration:    params.ExpirationUnixMs,
		Contract: []*core.Transaction_Contract{
			{
				Type:      core.Transaction_Contract_TransferContract,
				Parameter: parameter,
			},
		},
		Timestamp: params.TimestampUnixMs,
	}

	encoded, err := (proto.MarshalOptions{
		NoUnkeyedLiterals: struct{}{},
		AllowPartial:      false,
		Deterministic:     true,
		UseCachedSize:     false,
	}).Marshal(raw)
	require.NoError(t, err,
		"test fixture: marshalling raw_data: %v", err)

	return sha256.Sum256(encoded)
}
