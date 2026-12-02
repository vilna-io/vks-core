package secp256k1_test

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// This implementation switches with CGO_ENABLED. Production dependencies must
// not change signature behavior according to the consumer's build environment.
const forbidden = "github.com/ethereum/go-ethereum/crypto"

// Independent signing fixtures may use go-ethereum; production code must not
// acquire it directly or transitively.
func TestPackageDoesNotImportACGOSwitchedCryptoImplementation(t *testing.T) {
	t.Parallel()

	// Without -test, go list traverses only the production dependency graph.
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", ".").Output()
	require.NoError(t, err,
		"go list -deps: %v", err)

	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		require.NotEqual(t, forbidden, line,
			"secp256k1 depends on %s, whose implementation changes with CGO_ENABLED", forbidden)
	}
}
