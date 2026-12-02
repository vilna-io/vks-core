package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/vilna-io/vks-core/canonical"
)

// noteCanonical describes the vector's encoding and domain-separated hash.
const noteCanonical = "Canonical field encoding with domain-separated SHA-256: " +
	"sha256(domain || 0x00 || canonical bytes)."

// errUnknownCanonicalKind marks a recorded field kind this producer cannot
// re-encode. The kinds are package literals, so reaching it is a generator
// defect, not bad input.
var errUnknownCanonicalKind = errors.New("canonical vector: unknown field kind")

// The field-kind names canonical.json records.
const (
	kindString = "string"
	kindUint64 = "uint64"
	kindBytes  = "bytes"
)

// canonicalVecField is one recorded encoder call of the vector's single
// case: the kind name the file shows and the value that goes with it.
type canonicalVecField struct {
	kind   string
	value  string // the string/bytes kinds' payload
	number uint64 // the uint64 kind's payload
}

// buildCanonicalVector produces canonical.json.
//
// Like accessrule.json, this file is hand-shaped -- the case's fields are
// one-line objects whose "value" columns are aligned, a layout no JSON
// encoder emits -- so the arrangement is template work. The recorded bytes
// are not: canonical_hex comes from the encoder itself, and hash from the
// module's own domain-separated hash of those bytes, exactly the two values
// the reader test checks. The alignment width is derived from the rows
// rather than hardcoded, which is what keeps the third row's extra space
// honest: it falls out of "bytes" being one character shorter than the
// other kinds.
func buildCanonicalVector() ([]byte, error) {
	fields := []canonicalVecField{
		{kind: kindString, value: "hi", number: 0},
		{kind: kindUint64, value: "", number: 1},
		{kind: kindBytes, value: "", number: 0},
	}

	body := canonical.New()
	for _, field := range fields {
		switch field.kind {
		case kindString:
			body.String(field.value)
		case kindUint64:
			body.Uint64(field.number)
		case kindBytes:
			body.Bytes([]byte(field.value))
		default:
			return nil, fmt.Errorf("%w: %q", errUnknownCanonicalKind, field.kind)
		}
	}

	encoded := body.Finish()

	const hashDomain = canonical.DomainAccountManifest

	b := make([]byte, 0, templateBufferCap)

	b = append(b, "{\n"...)
	b = append(b, "  \"note\": "...)
	b = append(b, jstr(noteCanonical)...)
	b = append(b, ",\n  \"cases\": [\n    {\n"...)
	b = append(b, "      \"name\": \"string, uint64, empty bytes\",\n"...)
	b = append(b, "      \"fields\": [\n"...)
	b = append(b, alignCanonicalFieldRows(fields)...)
	b = append(b, "      ],\n"...)
	b = append(b, "      \"canonical_hex\": "...)
	b = append(b, jstr(hex.EncodeToString(encoded))...)
	b = append(b, ",\n      \"hash\": {\n"...)
	b = append(b, "        \"domain\": "...)
	b = append(b, jstr(string(hashDomain))...)
	b = append(b, ",\n        \"value\": "...)
	b = append(b, jstr(canonical.HashString(hashDomain, encoded))...)
	b = append(b, "\n      }\n    }\n  ]\n}\n"...)

	return b, nil
}

// alignCanonicalFieldRows renders the case's field rows as one-line objects
// whose "value" keys align across rows, the layout the committed file
// carries. The pad derives from the longest kind name present, so the extra
// space on the "bytes" row is computed, not typed.
func alignCanonicalFieldRows(fields []canonicalVecField) string {
	longest := 0
	for _, field := range fields {
		if len(field.kind) > longest {
			longest = len(field.kind)
		}
	}

	rows := make([]string, 0, len(fields))
	for _, field := range fields {
		pad := strings.Repeat(" ", longest-len(field.kind))

		rows = append(rows, "        {\"kind\": "+jstr(field.kind)+","+pad+" \"value\": "+
			canonicalFieldValue(field)+"}")
	}

	return strings.Join(rows, ",\n") + "\n"
}

// canonicalFieldValue renders one field's value the way the file shows it:
// quoted for the string kinds, bare digits for uint64.
func canonicalFieldValue(field canonicalVecField) string {
	if field.kind == kindUint64 {
		return juint(field.number)
	}

	return jstr(field.value)
}
