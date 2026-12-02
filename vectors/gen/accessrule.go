package main

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/accessrule"
)

// noteAccessrule is accessrule.json's note, which names the demo rule's
// provenance.
const noteAccessrule = "Demo rule from accessrule/README.md: owner AND 1-of(limits, manager). " +
	"UUIDs are fixed so this vector is reproducible."

// buildAccessruleVector produces accessrule.json.
//
// This one file is hand-shaped rather than encoder output -- single-member
// arrays inline, the note first -- and its layout is the file's own history
// (it is the oldest vector here, written before the rest were regenerated).
// The VALUES are still entirely the package's: rule.Canonical(), rule.Hash()
// and rule.MinimalQuorums() produce every computed field, so a change in any
// of them still lands in the diff. Only the arrangement of the bytes is
// frozen.
func buildAccessruleVector() ([]byte, error) {
	rule := accessrule.Rule{
		Required:  []uuid.UUID{mustParseUUID(demoOwnerIDString)},
		Optional:  []uuid.UUID{mustParseUUID(demoLimitsIDString), mustParseUUID(demoManagerIDString)},
		Threshold: demoThreshold,
	}

	quorums, err := rule.MinimalQuorums()
	if err != nil {
		return nil, fmt.Errorf("minimal quorums: %w", err)
	}

	optionalQuoted := make([]string, 0, len(rule.Optional))
	for _, id := range rule.Optional {
		optionalQuoted = append(optionalQuoted, jstr(id.String()))
	}

	quorumRows := make([]string, 0, len(quorums))
	for _, quorum := range quorums {
		quorumRows = append(quorumRows, "    "+inlineQuotedIDs(quorum))
	}

	b := make([]byte, 0, templateBufferCap)

	b = append(b, "{\n"...)
	b = append(b, "  \"note\": "...)
	b = append(b, jstr(noteAccessrule)...)
	b = append(b, ",\n  \"rule\": {\n"...)
	b = append(b, "    \"required\": "...)
	b = append(b, inlineQuotedIDs(rule.Required)...)
	b = append(b, ",\n    \"optional\": [\n      "...)
	b = append(b, strings.Join(optionalQuoted, ",\n      ")...)
	b = append(b, "\n    ],\n"...)
	b = append(b, ("    \"threshold\": " + juint(uint64(rule.Threshold)))...)
	b = append(b, "\n  },\n"...)
	b = append(b, "  \"canonical_hex\": "...)
	b = append(b, jstr(hex.EncodeToString(rule.Canonical()))...)
	b = append(b, ",\n  \"hash\": "...)
	b = append(b, jstr(rule.Hash())...)
	b = append(b, ",\n  \"minimal_quorums\": [\n"...)
	b = append(b, strings.Join(quorumRows, ",\n")...)
	b = append(b, "\n  ]\n}\n"...)

	return b, nil
}

// inlineQuotedIDs renders one signer-id list as a single-line JSON array.
func inlineQuotedIDs(ids []uuid.UUID) string {
	quoted := make([]string, 0, len(ids))
	for _, id := range ids {
		quoted = append(quoted, jstr(id.String()))
	}

	return "[" + strings.Join(quoted, ", ") + "]"
}
