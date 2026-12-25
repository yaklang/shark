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

func TestStartReportsDeviceOpenFailure(t *testing.T) {
	const first, second = "shark-missing-0", "shark-missing-1"
	for _, spec := range []struct {
		name    string
		options []CaptureOption
	}{
		{"device", []CaptureOption{WithDevice(first, second)}},
		{"adapter", []CaptureOption{WithDeviceAdapter(&DeviceAdapter{DeviceName: first}, &DeviceAdapter{DeviceName: second})}},
		{"cached", []CaptureOption{WithDevice(first, second), WithEnableCache(true)}},
	} {
		t.Run(spec.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := Start(append(spec.options, WithContext(ctx))...)
			require.ErrorContains(t, err, first)
			require.ErrorContains(t, err, second)
			require.NoError(t, ctx.Err(), "open failure must not wait for cancellation")
		})
	}
}

// A brief link down surfaces as a read error on a handle that recovers.
func TestLiveCaptureContinuesAfterTransientReadError(t *testing.T) {
	var file bytes.Buffer
	w := pcapgo.NewWriter(&file)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	frame := make([]byte, 60)
	info := gopacket.CaptureInfo{CaptureLength: len(frame), Length: len(frame)}
	require.NoError(t, w.WritePacket(info, frame))
	// An oversized record header fails one read and leaves the next record readable.
	file.Write(bytes.Repeat([]byte{0xff}, 16))
	require.NoError(t, w.WritePacket(info, frame))
	name := filepath.Join(t.TempDir(), "input.pcap")
	require.NoError(t, os.WriteFile(name, file.Bytes(), 0o600))

	// An offline handle without a configured filename takes the live path.
	handle, err := OpenFile(name)
	require.NoError(t, err)
	defer handle.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	packets := 0
	conf := NewDefaultConfig()
	require.NoError(t, WithEveryPacket(func(gopacket.Packet) { packets++ })(conf))
	conf.trafficPool = newTrafficPool(ctx, conf.tcpPoolOptions())
	defer conf.trafficPool.Close()
	require.NoError(t, _open(conf, ctx, WrapPcapHandle(handle)))
	require.Equal(t, 2, packets, "capture must continue after the read error")
}
