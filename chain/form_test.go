package chain_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-core/chain"
)

// TestFormValuesAreClosed pins the two spellings a Form may carry, against
// the generator's own list rather than against a literal this test writes
// out. The previous version compared a two-element literal to the number
// two, which no third constant could ever contradict: a spelling added to
// form.go now changes FormValues() and fails here, which is what "closed"
// has to mean.
func TestFormValuesAreClosed(t *testing.T) {
	t.Parallel()

	require.Equal(t, []chain.Form{chain.FormTransaction, chain.FormIngredient}, chain.FormValues())

	// The wire spellings themselves: the families and chaintest compare
	// against these strings, and a rename in the ENUM block would travel
	// silently into every view and every assembled result without this.
	require.Equal(t, chain.FormTransaction, chain.Form("transaction"))
	require.Equal(t, chain.FormIngredient, chain.Form("ingredient"))
}

// TestFormParsesOnlyItsOwnSpellings: the generated parser and IsValid are
// what a caller outside this module reads a form back with, so a third
// string must be refused rather than silently carried.
func TestFormParsesOnlyItsOwnSpellings(t *testing.T) {
	t.Parallel()

	for _, form := range chain.FormValues() {
		parsed, err := chain.ParseForm(string(form))
		require.NoError(t, err)
		require.Equal(t, form, parsed)
		require.True(t, form.IsValid())
	}

	_, err := chain.ParseForm("broadcast")
	require.ErrorIs(t, err, chain.ErrInvalidForm)
	require.False(t, chain.Form("").IsValid())
}
