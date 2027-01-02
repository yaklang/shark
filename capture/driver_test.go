package capture

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"github.com/yaklang/pcap"
	"github.com/yaklang/shark/pcaputil"
)

func TestReadErrorKeepsNativeCause(t *testing.T) {
	var file bytes.Buffer
	require.NoError(t, pcapgo.NewWriter(&file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	file.Write([]byte{1, 2, 3}) // a partial record header
	name := filepath.Join(t.TempDir(), "input.pcap")
	require.NoError(t, os.WriteFile(name, file.Bytes(), 0o600))
	for _, zeroCopy := range []bool{false, true} {
		handle, err := nativeDriver{}.OpenOffline(name)
		require.NoError(t, err)
		defer handle.Close()
		read := handle.ReadPacketData
		if zeroCopy {
			read = handle.ZeroCopyReadPacketData
		}
		_, _, err = read()
		require.ErrorIs(t, err, pcaputil.ErrCaptureRead)
		require.ErrorIs(t, err, pcap.NextErrorReadError)
	}
}
