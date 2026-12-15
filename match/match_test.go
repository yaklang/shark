package match_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/yaklang/shark/match"
)

func TestSet(t *testing.T) {
	_, err := match.Compile()
	require.Error(t, err)
	_, err = match.Compile("(")
	require.Error(t, err)
	s, err := match.Compile("(?i)example", "absent", "[0-9]{3}")
	require.NoError(t, err)
	defer s.Close()
	hits, err := s.Indexes([]byte("EXAMPLE example 123"))
	require.NoError(t, err)
	require.ElementsMatch(t, []int{0, 2}, hits)
	hits, err = s.Indexes([]byte("nothing"))
	require.NoError(t, err)
	require.Empty(t, hits)
}
