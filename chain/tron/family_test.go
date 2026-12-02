package tron_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-core/chain/tron"
)

// TestFamilyIDIsTron is a minimal sanity check that the family answers its
// own identity correctly -- every consumer reaches this package through a
// chain.Set member (the composition root's map literal, no registry any
// more), and the member it finds there must answer protocol.FamilyTron.
func TestFamilyIDIsTron(t *testing.T) {
	t.Parallel()

	require.Equal(t, protocol.FamilyTron, (tron.Family{}).ID())
}
