package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"unicode/utf8"
)

// jstr's layout constants: the two quote bytes every string gains, the
// boundary of ASCII's control range, and the two code points JSON escapes
// unconditionally because they are unsafe inside a JavaScript literal.
const (
	jstrQuotePad           = 2
	maxControlRune         = 0x20
	lineSeparatorRune      = 0x2028
	paragraphSeparatorRune = 0x2029

	// templateBufferCap sizes the two hand-shaped files' build buffers;
	// both committed files sit just under a kilobyte.
	templateBufferCap = 1024
)

// marshalVector renders v the way every structured vector file is written:
// two-space indent, map keys in Go's sorted order, HTML escaping off so
// characters like the `>=` in secp256k1.json's note survive verbatim, and
// one trailing newline. Struct-typed files lean on field order instead of
// sorted keys; both forms share this encoder.
func marshalVector(v any) ([]byte, error) {
	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")

	err := enc.Encode(v)
	if err != nil {
		return nil, fmt.Errorf("encoding vector JSON: %w", err)
	}

	return buf.Bytes(), nil
}

// jstr quotes s as a JSON string exactly the way encoding/json does with
// HTML escaping off. The two hand-shaped files (accessrule.json,
// canonical.json) are byte-identical to that form, and keeping the quoter
// next to the templates that depend on it is what makes the agreement
// checkable. Every input is a Go string literal in this package, so invalid
// UTF-8 never reaches it.
func jstr(s string) string {
	const hexDigits = "0123456789abcdef"

	out := make([]byte, 0, len(s)+jstrQuotePad)

	out = append(out, '"')

	for _, r := range s {
		switch r {
		case '"', '\\':
			out = append(out, '\\', byte(r))
		case '\n':
			out = append(out, '\\', 'n')
		case '\r':
			out = append(out, '\\', 'r')
		case '\t':
			out = append(out, '\\', 't')
		case lineSeparatorRune:
			out = append(out, `\u2028`...)
		case paragraphSeparatorRune:
			out = append(out, `\u2029`...)
		default:
			if r < maxControlRune {
				out = append(out, '\\', 'u', '0', '0', hexDigits[r>>4], hexDigits[r&0x0f])

				continue
			}

			out = utf8.AppendRune(out, r)
		}
	}

	return string(append(out, '"'))
}

// juint renders one non-negative integer the way encoding/json writes it:
// bare digits, no quotes. The templates use it for the numeric values the
// hand-shaped files carry (a threshold, a uint64 field value).
func juint(v uint64) string {
	return strconv.FormatUint(v, 10)
}
