package canonical_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/canonical"
)

// The hand-encoded vector uses these fields:
//
//	field_count = 3
//	field 1: uvarint(2) || "hi"          -> 02 68 69
//	field 2: uvarint(8) || uint64(1) BE  -> 08 00..01
//	field 3: uvarint(0) ||               -> 00
//
// canonical = 03 02 68 69 08 0000000000000001 00.
func TestEncoderProducesTheFixedVector(t *testing.T) {
	t.Parallel()

	got := canonical.New().
		String("hi").
		Uint64(1).
		Bytes(nil).
		Finish()

	const want = "0302686908000000000000000100"
	require.Equal(t, want, hex.EncodeToString(got),
		"\n got %s\nwant %s", hex.EncodeToString(got), want)
}

func TestHashIsDomainSeparated(t *testing.T) {
	t.Parallel()

	body := canonical.New().String("same").Finish()

	a := canonical.Hash(canonical.DomainVaultManifest, body)
	b := canonical.Hash(canonical.DomainTxIntent, body)
	require.NotEqual(t, b, a,
		"two domains hashed identical bytes to the same digest: "+
			"domain separation is not applied")
}

func TestRepeatedIsOrderSensitive(t *testing.T) {
	t.Parallel()
	items := []string{"a", "b"}
	forward := canonical.New().
		Repeated(len(items), func(i int, sub *canonical.Encoder) { sub.String(items[i]) }).
		Finish()
	rev := []string{"b", "a"}
	backward := canonical.New().
		Repeated(len(rev), func(i int, sub *canonical.Encoder) { sub.String(rev[i]) }).
		Finish()
	require.NotEqual(t, string(backward), string(forward),
		"reordering a repeated field did not change the encoding; "+
			"callers must sort canonically before encoding")
}

// The same underlying bytes "ab" can arise from a single field "ab" or from
// two fields "a" and "b" concatenated. Without length prefixes those two
// splits would be indistinguishable on the wire; with them they must not be.
func TestLengthPrefixPreventsConcatenationAmbiguity(t *testing.T) {
	t.Parallel()

	oneField := canonical.New().String("ab").String("").Finish()
	twoFields := canonical.New().String("a").String("b").Finish()
	require.NotEqual(t, string(twoFields), string(oneField),
		"splitting \"ab\" across a different field boundary produced the same "+
			"encoding: length-prefixing does not prevent concatenation ambiguity")
}

type canonicalVectorFile struct {
	Note  string            `json:"note"`
	Cases []canonicalVector `json:"cases"`
}

type canonicalVector struct {
	Name         string              `json:"name"`
	Fields       []canonicalVecField `json:"fields"`
	CanonicalHex string              `json:"canonical_hex"`
	Hash         canonicalVecHash    `json:"hash"`
}

type canonicalVecField struct {
	Kind  string `json:"kind"`
	Value any    `json:"value"`
}

type canonicalVecHash struct {
	Domain string `json:"domain"`
	Value  string `json:"value"`
}

// encodeVectorField appends one recorded field to enc according to its
// recorded kind. t.Fatal on an unrecognized kind or a value that does not
// match it: a vector file that cannot be reproduced is not a check.
func encodeVectorField(t *testing.T, enc *canonical.Encoder, caseName string, field canonicalVecField) {
	t.Helper()

	switch field.Kind {
	case "string":
		s, ok := field.Value.(string)
		require.True(t, ok, "case %q: field kind %q needs a string value", caseName, field.Kind)

		enc.String(s)
	case "bytes":
		s, ok := field.Value.(string)
		require.True(t, ok, "case %q: field kind %q needs a string value", caseName, field.Kind)

		enc.Bytes([]byte(s))
	case "uint64":
		n, ok := field.Value.(float64)
		require.True(t, ok, "case %q: field kind %q needs a numeric value", caseName, field.Kind)

		enc.Uint64(uint64(n))
	default:
		require.FailNowf(t, "unknown canonical vector field",
			"case %q: unknown field kind %q", caseName, field.Kind)
	}
}

// TestVectorFileReproducesTheEncoding reads testdata/vectors/canonical.json,
// re-encodes each case from its recorded fields and checks the result against
// the recorded canonical_hex and hash. Without this test the vector file is a
// comment nobody checks, not a check.
func TestVectorFileReproducesTheEncoding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../testdata/vectors/canonical.json")
	require.NoError(t, err,
		"reading vector file: %v", err)

	var file canonicalVectorFile

	err = json.Unmarshal(raw, &file)
	require.NoError(t, err,
		"parsing vector file: %v", err)
	require.Len(t, file.Cases, 1,
		"canonical.json has %d cases, want 1: a case was added or removed. "+
			"Update this count deliberately -- the one case pins the string/uint64/empty-bytes "+
			"mix documented in canonical/README.md's \"Test vector\" section.", len(file.Cases))

	for _, tc := range file.Cases {
		enc := canonical.New()
		for _, f := range tc.Fields {
			encodeVectorField(t, enc, tc.Name, f)
		}

		got := enc.Finish()
		require.Equal(t, tc.CanonicalHex, hex.EncodeToString(got),
			"case %q: canonical mismatch\n got %s\nwant %s",
			tc.Name, hex.EncodeToString(got), tc.CanonicalHex)

		// The vector names a separator by its string; Domains() is the
		// module's own list. Without this the file is self-consistent and
		// unanchored -- rename the constant in domains.go and the vector
		// would keep passing while naming a domain the module no longer
		// has.
		require.Contains(t, canonical.Domains(), canonical.Domain(tc.Hash.Domain),
			"case %q: hash domain %q is not one of canonical.Domains()", tc.Name, tc.Hash.Domain)

		gotHash := canonical.HashString(canonical.Domain(tc.Hash.Domain), got)
		require.Equal(t, tc.Hash.Value, gotHash,
			"case %q: hash mismatch\n got %s\nwant %s", tc.Name, gotHash, tc.Hash.Value)
	}
}

// TestDecoderRoundTripsEveryFieldKind encodes one of every field kind, decodes
// them back in order and compares. Int64 carries a negative value: the
// two's-complement round-trip is invisible unless one is in the fixture.
func TestDecoderRoundTripsEveryFieldKind(t *testing.T) {
	t.Parallel()

	nested := canonical.New().String("inner").Finish()
	items := []string{"x", "y", "z"}
	encoded := canonical.New().
		String("hello").
		Uint64(42).
		Int64(-7).
		Bytes([]byte{0x01, 0x02, 0x03}).
		Nested(nested).
		Repeated(len(items), func(i int, sub *canonical.Encoder) { sub.String(items[i]) }).
		Finish()

	dec, err := canonical.NewDecoder(encoded)
	require.NoError(t, err,
		"NewDecoder: %v", err)

	gotString, err := dec.String()
	require.NoError(t, err,
		"String(): %v", err)
	require.Equal(t, "hello", gotString,
		"String() = %q, want %q", gotString, "hello")

	gotUint64, err := dec.Uint64()
	require.NoError(t, err,
		"Uint64(): %v", err)
	require.Equal(t, uint64(42), gotUint64,
		"Uint64() = %d, want 42", gotUint64)

	gotInt64, err := dec.Int64()
	require.NoError(t, err,
		"Int64(): %v", err)
	require.Equal(t, int64(-7), gotInt64,
		"Int64() = %d, want -7", gotInt64)

	gotBytes, err := dec.Bytes()
	require.NoError(t, err,
		"Bytes(): %v", err)
	require.Equal(t, "\x01\x02\x03", string(gotBytes),
		"Bytes() = %x, want 010203", gotBytes)

	gotNested, err := dec.Nested()
	require.NoError(t, err,
		"Nested(): %v", err)
	require.Equal(t, string(nested), string(gotNested),
		"Nested() = %x, want %x", gotNested, nested)

	gotRepeated, err := dec.Repeated()
	require.NoError(t, err,
		"Repeated(): %v", err)
	require.Len(t, gotRepeated, len(items),
		"Repeated() returned %d elements, want %d", len(gotRepeated), len(items))

	for i, item := range items {
		require.Equal(t, item, string(gotRepeated[i]),
			"Repeated()[%d] = %q, want %q", i, gotRepeated[i], item)
	}

	err = dec.Finish()
	require.NoError(t, err,
		"Finish(): %v", err)
}

// TestDecoderRejectsTrailingBytes appends one byte after a valid encoding.
// Trailing bytes mean the input was not produced by this encoder, and
// Finish must catch that rather than silently ignoring the extra byte.
func TestDecoderRejectsTrailingBytes(t *testing.T) {
	t.Parallel()

	valid := canonical.New().String("hi").Finish()
	tampered := append(append([]byte{}, valid...), 0xFF)
	dec, err := canonical.NewDecoder(tampered)
	require.NoError(t, err,
		"NewDecoder: %v", err)

	_, err = dec.String()
	require.NoError(t, err,
		"String(): %v", err)

	err = dec.Finish()
	require.Error(t, err,
		"Finish() accepted trailing bytes after the last declared field")
	require.ErrorIs(t, err, canonical.ErrMalformed)
}

// TestDecoderRejectsATruncatedField encodes a valid field and then cuts bytes
// off the end, so the length prefix promises more data than remains. The
// decoder must error, not panic and not silently return a short slice.
func TestDecoderRejectsATruncatedField(t *testing.T) {
	t.Parallel()

	full := canonical.New().String("hello").Finish()
	truncated := full[:len(full)-2]

	dec, err := canonical.NewDecoder(truncated)
	require.NoError(t, err,
		"NewDecoder: %v", err)

	_, err = dec.String()
	require.Error(t, err,
		"String() accepted a length prefix promising more bytes than remain")
	require.ErrorIs(t, err, canonical.ErrMalformed)
}

// TestDecoderRejectsATruncatedUvarint targets a different failure than a
// short field body: the length-prefix varint itself never terminates because
// the byte after the continuation bit is missing.
func TestDecoderRejectsATruncatedUvarint(t *testing.T) {
	t.Parallel()

	// field_count = 1, followed by a single length-prefix byte with its
	// continuation bit set and nothing after it.
	dec, err := canonical.NewDecoder([]byte{0x01, 0xFF})
	require.NoError(t, err,
		"NewDecoder: %v", err)

	_, err = dec.String()
	require.Error(t, err,
		"String() accepted a truncated length-prefix uvarint")
}

// TestDecoderRejectsAnUnreadField reads two of three declared fields and
// calls Finish without reading the third.
func TestDecoderRejectsAnUnreadField(t *testing.T) {
	t.Parallel()

	encoded := canonical.New().String("a").String("b").String("c").Finish()

	dec, err := canonical.NewDecoder(encoded)
	require.NoError(t, err,
		"NewDecoder: %v", err)

	_, err = dec.String()
	require.NoError(t, err,
		"String() #1: %v", err)

	_, err = dec.String()
	require.NoError(t, err,
		"String() #2: %v", err)

	err = dec.Finish()
	require.Error(t, err,
		"Finish() accepted a decoder that left a declared field unread")
	require.ErrorIs(t, err, canonical.ErrMalformed)
}

// TestDecoderRejectsReadingPastDeclaredFieldCount reads one more field than
// was declared. Running past the count is an error, not a zero value: a
// caller that misreads the field order must not get silently plausible data.
func TestDecoderRejectsReadingPastDeclaredFieldCount(t *testing.T) {
	t.Parallel()

	encoded := canonical.New().String("only").Finish()

	dec, err := canonical.NewDecoder(encoded)
	require.NoError(t, err,
		"NewDecoder: %v", err)

	_, err = dec.String()
	require.NoError(t, err,
		"String() #1: %v", err)

	_, err = dec.String()
	require.Error(t, err,
		"String() past the declared field count returned no error")
}

// TestDecoderRejectsMalformedTopLevelInput covers inputs the decoder must
// reject at NewDecoder itself, before any field is read: empty input, and a
// field-count uvarint whose continuation bit is set with nothing after it.
// Neither may panic.
func TestDecoderRejectsMalformedTopLevelInput(t *testing.T) {
	t.Parallel()

	cases := map[string][]byte{
		"empty input":                   nil,
		"truncated field-count uvarint": {0xFF},
		// Eleven continuation bytes: no seven-bit group ever terminates
		// within 64 bits of payload, so binary.Uvarint reports overflow
		// (negative n). Existing behavior was correct on inspection but had
		// no test pinning it against a silent regression.
		"field-count uvarint overflows 64 bits": {
			0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01,
		},
	}

	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := canonical.NewDecoder(input)
			require.Error(t, err,
				"NewDecoder(%s) returned no error", name)
		})
	}
}

// TestDecoderRejectsNonMinimalUvarint is the load-bearing test for the
// package's canonicalness guarantee (README: "one field set
// corresponds to exactly one byte sequence", SEC-12): binary.Uvarint
// accepts redundant continuation bytes, so without an explicit minimality
// check the same field list has many valid byte encodings. 0x82 0x00 decodes
// to the same value 2 as the minimal 0x02, but is a different byte string —
// a decoder that accepts both breaks the one-artifact-one-hash contract this
// whole package exists to provide (SEC-03).
func TestDecoderRejectsNonMinimalUvarint(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		// field_count encoded as 0x81 0x00 (= 1) instead of the minimal
		// 0x01, followed by a field whose own length prefix is likewise
		// non-minimal (0x82 0x00 instead of 0x02) for the 2-byte body "hi".
		// This is canonical.New().String("hi").Finish() (hex "0102 6869",
		// minimally "01026869") malleated at both uvarint sites at once.
		"non-minimal field count":         "810082006869",
		"non-minimal field length prefix": "0182006869",
	}

	for name, hexInput := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			input, err := hex.DecodeString(hexInput)
			require.NoError(t, err,
				"test fixture: invalid hex %q: %v", hexInput, err)

			dec, err := canonical.NewDecoder(input)
			if err != nil {
				// Rejected at NewDecoder (the field-count case) — acceptable.
				require.ErrorIs(t, err, canonical.ErrMalformed)

				return
			}

			_, err = dec.String()
			require.Error(t, err,
				"case %q: decoded a non-minimal uvarint instead of rejecting it", name)
			require.ErrorIs(t, err, canonical.ErrMalformed)
		})
	}
}

// TestDecoderRejectsTrailingBytesInARepeatedField mirrors
// TestDecoderRejectsTrailingBytes one level down: a Repeated field's own
// sub-buffer must not have bytes left over after its declared element count
// is fully read, for the same reason Finish rejects trailing bytes at the
// top level. The encoding is built by hand because Encoder.Repeated cannot
// itself produce a count that understates its payload.
func TestDecoderRejectsTrailingBytesInARepeatedField(t *testing.T) {
	t.Parallel()

	// Repeated field payload: uvarint(count=1) || element "a" (length-
	// prefixed), plus one stray trailing byte the declared count does not
	// account for.
	repeatedPayload := []byte{0x01, 0x01, 'a', 0x00}
	// Top level: field_count=1, one field whose value is repeatedPayload.
	encoded := append([]byte{0x01, byte(len(repeatedPayload))}, repeatedPayload...)
	dec, err := canonical.NewDecoder(encoded)
	require.NoError(t, err,
		"NewDecoder: %v", err)

	_, err = dec.Repeated()
	require.Error(t, err,
		"Repeated() accepted a payload with bytes left over after its declared element count")
}
