package protocol_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/protocol"
)

func TestIntentKindIsValid(t *testing.T) {
	t.Parallel()
	require.False(t, protocol.IntentKind("").IsValid())
	require.True(t, protocol.IntentKind("anything").IsValid())
}
