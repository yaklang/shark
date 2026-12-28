package pcaputil

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestCachedHandleRemovalStopsPacketReader(t *testing.T) {
	var file bytes.Buffer
	require.NoError(t, pcapgo.NewWriter(&file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	name := filepath.Join(t.TempDir(), "empty.pcap")
	require.NoError(t, os.WriteFile(name, file.Bytes(), 0o600))
	handle, err := OpenFile(name)
	require.NoError(t, err)
	wrapper := WrapPcapHandle(handle)
	wrapper.close() // reads now fail without reporting EOF

	ctx, cancel := context.WithCancel(context.Background())
	daemon := &daemonCache{handler: wrapper, ctx: ctx, cancel: cancel}
	packets := daemon.packets(gopacket.NewPacketSource(wrapper, layers.LinkTypeEthernet))
	key := t.Name()
	registerDaemonCache(key, daemon)
	captureDaemonCache.Remove(key)
	select {
	case _, open := <-packets:
		require.False(t, open)
	case <-time.After(5 * time.Second):
		t.Fatal("the packet reader outlived its cached handle")
	}
}
