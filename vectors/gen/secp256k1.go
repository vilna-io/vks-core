package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/vilna-io/vks-core/secp256k1"
)

// secp256k1DigestPreimage is the string secp256k1.json records twice -- as
// itself and as its hash -- so the file states where the digest came from
// and the statement is checked rather than trusted. keyprofile.json's
// secp256k1 triple signs the same digest.
const secp256k1DigestPreimage = "vks-core secp256k1 vector"

// noteSecp256k1 is secp256k1.json's note: the file's own account of what its
// cases do and do not prove, and of the external provenance of every value.
const noteSecp256k1 = "secp256k1 boundary vectors for ParseDER / IsLowS / Verify / RecoverParity. " +
	"Every case is run through all four functions and checked against both the value and the " +
	"sentinel error it must wrap; an empty *_error means the call must succeed. All seven cases " +
	"share one public key and one digest: public_key_hex is the SEC1 uncompressed point for " +
	"private key 1 (the generator point G, the same value evm_address.json's case 1 carries), " +
	"and digest_hex is SHA-256 of digest_preimage. Cases 4-6 pass ParseDER and fail in Verify -- " +
	"that is not a typo: ParseDER checks strict positivity, a width of at most 32 bytes and " +
	"canonical encoding (byte-exact re-encode of the parsed components), but not the " +
	"group-order cutoff -- and r = n is positive, canonical and fits in 32 bytes; the cutoff " +
	"belongs to ModNScalar.SetByteSlice, i.e. to Verify. Each of the three asserts both stages, " +
	"and that is exactly as far as the claim " +
	"goes: a cutoff that migrated from Verify into ParseDER fails this file rather than passing " +
	"quietly. What these cases do NOT prove is that the cutoff lives in Verify's own two `>= N` " +
	"rejections -- delete both and the suite stays green, because SetByteSlice reduces r = n to " +
	"0 and r = n+1 to 1, and dcrd's own Verify rejects the reduced signature anyway. Those two " +
	"lines are a faithful port of go-ethereum's branch and stay, but code review holds them, not " +
	"a test. The group order n is " +
	"115792089237316195423570985008687907852837564279074904382605163141518161494337, so cases " +
	"4-6 can be read off the hex by eye. Provenance: no value here was produced by the " +
	"implementation it checks. The public key and the RFC6979 deterministic signature (r, s and " +
	"the recovery bit v) were computed twice, by coincurve 21.0.0 (bindings to libsecp256k1) and " +
	"by the pure-Python ecdsa 0.19.2 package with its RFC6979 nonce and the low-S " +
	"canonicalisation done by hand, and the two agreed byte for byte; the DER framing was " +
	"hand-rolled in Python, a third encoder independent of Go's encoding/asn1. Case 2's high-S " +
	"twin was confirmed to verify mathematically by pure-Python ecdsa, which does not enforce " +
	"low-S -- so Verify's rejection of it is policy inherited from libsecp256k1, not arithmetic. " +
	"For cases 4-7, libsecp256k1 recovery was run for both v in {0, 1} and neither yields the " +
	"generator point, which is what recover_parity_error records."

// secp256k1VectorFile mirrors testdata/vectors/secp256k1.json: the file's
// field order is a struct's declaration order, not a map's sorted one.
type secp256k1VectorFile struct {
	Note           string            `json:"note"`
	DigestPreimage string            `json:"digest_preimage"`
	DigestHex      string            `json:"digest_hex"`
	PublicKeyHex   string            `json:"public_key_hex"`
	Cases          []secp256k1Vector `json:"cases"`
}

// secp256k1Vector is one row. IsLowS and RecoverParity are pointers because
// null in the file means "this call must fail": the nil-ness pairs with the
// recorded error code, and the reader test enforces the pairing.
type secp256k1Vector struct {
	Name               string `json:"name"`
	DERHex             string `json:"der_hex"`
	ParseDERError      string `json:"parse_der_error"`
	RSHex              string `json:"rs_hex"`
	IsLowS             *bool  `json:"is_low_s"`
	VerifyError        string `json:"verify_error"`
	RecoverParity      *int   `json:"recover_parity"`
	RecoverParityError string `json:"recover_parity_error"`
}

// secp256k1CaseInput is the literal half of one case: its name and the DER
// bytes, both of which came from coincurve and pure-Python ecdsa, not from
// the implementation under test. Everything else in the row is computed.
type secp256k1CaseInput struct {
	name   string
	derHex string
}

// secp256k1CaseInputs returns the seven recorded DER inputs.
func secp256k1CaseInputs() []secp256k1CaseInput {
	return []secp256k1CaseInput{
		{
			name: "valid low-S signature by private key 1 over the digest",
			derHex: "304402206bd20433994cda605ea411aa8d4cb6f80d7202967c2c22b9bdf117b20fea81fd" +
				"0220200150d202f4fb9c91efb213b01eb0445d5548c9ce8c4745549f91d70551491c",
		},
		{
			name: "high-S twin: s replaced by n-s, mathematically valid, rejected as malleable",
			derHex: "304502206bd20433994cda605ea411aa8d4cb6f80d7202967c2c22b9bdf117b20fea81fd" +
				"022100dffeaf2dfd0b04636e104dec4fe14fba5d59941ce0bc58f66b32ccb5cae4f825",
		},
		{
			name:   "s = 0",
			derHex: "302502206bd20433994cda605ea411aa8d4cb6f80d7202967c2c22b9bdf117b20fea81fd020100",
		},
		{
			name: "r = n (the group order itself)",
			derHex: "3045022100fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141" +
				"0220200150d202f4fb9c91efb213b01eb0445d5548c9ce8c4745549f91d70551491c",
		},
		{
			name: "s = n (the group order itself)",
			derHex: "304502206bd20433994cda605ea411aa8d4cb6f80d7202967c2c22b9bdf117b20fea81fd" +
				"022100fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
		},
		{
			name: "r = n + 1",
			derHex: "3045022100fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142" +
				"0220200150d202f4fb9c91efb213b01eb0445d5548c9ce8c4745549f91d70551491c",
		},
		{
			name:   "r = 1, s = 1: syntactically flawless, related to nothing",
			derHex: "3006020101020101",
		},
	}
}

// buildSecp256k1Vector produces secp256k1.json. The names and DER bytes are
// literals with external provenance; every other cell is computed through
// the package's own four functions at generation time, so the file is both
// an external oracle and a live reproduction.
func buildSecp256k1Vector() ([]byte, error) {
	digest := sha256.Sum256([]byte(secp256k1DigestPreimage))
	pubSEC1 := mustHex(dkgPublicKeyHex)

	inputs := secp256k1CaseInputs()

	cases := make([]secp256k1Vector, 0, len(inputs))

	for _, input := range inputs {
		row, err := buildSecp256k1Case(input, pubSEC1, digest)
		if err != nil {
			return nil, err
		}

		cases = append(cases, row)
	}

	file := secp256k1VectorFile{
		Note:           noteSecp256k1,
		DigestPreimage: secp256k1DigestPreimage,
		DigestHex:      hex.EncodeToString(digest[:]),
		PublicKeyHex:   dkgPublicKeyHex,
		Cases:          cases,
	}

	return marshalVector(file)
}

// buildSecp256k1Case runs one recorded DER input through ParseDER, IsLowS,
// Verify and RecoverParity and assembles the full row. All four functions run
// on every row no matter how an earlier one fared -- a row whose ParseDER
// fails still records what Verify and RecoverParity say, exactly what the
// reader test replays. The error cells name the sentinel the failure must
// wrap; the nil-ness of the value cells pairs with them.
func buildSecp256k1Case(input secp256k1CaseInput, pubSEC1 []byte, digest [32]byte) (secp256k1Vector, error) {
	row := secp256k1Vector{
		Name:               input.name,
		DERHex:             input.derHex,
		ParseDERError:      "",
		RSHex:              "",
		IsLowS:             nil,
		VerifyError:        "",
		RecoverParity:      nil,
		RecoverParityError: "",
	}

	der := mustHex(input.derHex)

	parsed, parseErr := secp256k1.ParseDER(der)
	if parseErr != nil {
		codeErr := recordSentinel(&row.ParseDERError, parseErr)
		if codeErr != nil {
			return row, codeErr
		}
	} else {
		row.RSHex = hex.EncodeToString(parsed[:])

		low, lowErr := secp256k1.IsLowS(der)
		if lowErr != nil {
			// The file cannot express "ParseDER accepted but IsLowS
			// failed": IsLowS's only failure mode is ParseDER's, so
			// reaching here means the row's shape no longer fits reality
			// and the generator must stop rather than write a lying null.
			return row, fmt.Errorf("case %q: IsLowS after a successful ParseDER: %w", input.name, lowErr)
		}

		row.IsLowS = &low
	}

	verifyErr := secp256k1.Verify(pubSEC1, digest, der)

	codeErr := recordSentinel(&row.VerifyError, verifyErr)
	if codeErr != nil {
		return row, codeErr
	}

	parity, parityErr := secp256k1.RecoverParity(pubSEC1, digest, der)

	parityCodeErr := recordSentinel(&row.RecoverParityError, parityErr)
	if parityCodeErr != nil {
		return row, parityCodeErr
	}

	// A failed recovery leaves the value cell null and the row complete:
	// the error's name is in recover_parity_error, which is the pairing the
	// file records.
	if parityErr == nil {
		parityBit := int(parity)
		row.RecoverParity = &parityBit
	}

	return row, nil
}

// recordSentinel writes the sentinel name err wraps into cell -- the exact
// names the vector files record -- leaves the cell alone when err is nil,
// and reports a generator defect when err wraps neither known sentinel,
// because the file has no cell for such a shape.
func recordSentinel(cell *string, err error) error {
	if err == nil {
		return nil
	}

	code, codeErr := sentinelCode(err)
	if codeErr != nil {
		return codeErr
	}

	*cell = code

	return nil
}

// sentinelCode names the sentinel err wraps, using the exact names the
// vector files record. An error that wraps neither is a shape the file has
// no cell for, so it is a generator defect, not a value to write.
func sentinelCode(err error) (string, error) {
	switch {
	case errors.Is(err, secp256k1.ErrSignatureMalformed):
		return "ErrSignatureMalformed", nil
	case errors.Is(err, secp256k1.ErrSignatureInvalid):
		return "ErrSignatureInvalid", nil
	default:
		return "", fmt.Errorf("secp256k1 vector: unrecognized error shape: %w", err)
	}
}
