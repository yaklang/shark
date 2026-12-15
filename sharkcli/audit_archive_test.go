package sharkcli

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// Keep upstream's audit inputs intact without executing archived scripts.
func TestLiveAuditArchive(t *testing.T) {
	data, err := os.ReadFile("testdata/live-audit.zip")
	require.NoError(t, err)
	require.Equal(t, "6d750f35a64e052a20d873ce0521284d01974abcf01957b60175673488c3bec4", fmt.Sprintf("%x", sha256.Sum256(data)))
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	require.Len(t, z.File, 802)
	for _, member := range z.File {
		r, err := member.Open()
		require.NoError(t, err)
		_, err = io.Copy(io.Discard, r)
		require.NoError(t, r.Close())
		require.NoError(t, err, member.Name)
	}
}
