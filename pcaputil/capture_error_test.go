package pcaputil

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"github.com/yaklang/pcap"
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

func TestLiveCaptureReturnsReadError(t *testing.T) {
	var file bytes.Buffer
	w := pcapgo.NewWriter(&file)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	frame := make([]byte, 60)
	for range 2 {
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{CaptureLength: len(frame), Length: len(frame)}, frame))
	}
	for _, spec := range []struct {
		name    string
		data    []byte
		packets int
		err     error
	}{
		{"complete", file.Bytes(), 2, nil},
		{"truncated", file.Bytes()[:file.Len()-1], 1, pcap.NextErrorReadError},
	} {
		t.Run(spec.name, func(t *testing.T) {
			// An offline handle without a configured filename takes the live path.
			name := filepath.Join(t.TempDir(), "input.pcap")
			require.NoError(t, os.WriteFile(name, spec.data, 0o600))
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
			require.ErrorIs(t, _open(conf, ctx, WrapPcapHandle(handle)), spec.err)
			require.Equal(t, spec.packets, packets, "packets read before the error are delivered")
			require.NoError(t, ctx.Err())
		})
	}
}

func TestReadLivePackets(t *testing.T) {
	packet := gopacket.NewPacket(make([]byte, 60), layers.LayerTypeEthernet, gopacket.Lazy)
	t.Run("timeout is retried and the first read error is returned", func(t *testing.T) {
		results := []error{pcap.NextErrorTimeoutExpired, nil, pcap.NextErrorReadError}
		reads, handled := 0, 0
		err := readLivePackets(context.Background(), func() (gopacket.Packet, error) {
			err := results[reads]
			reads++
			return packet, err
		}, func(gopacket.Packet) { handled++ })
		require.ErrorIs(t, err, pcap.NextErrorReadError)
		require.Equal(t, len(results), reads)
		require.Equal(t, 1, handled)
	})
	t.Run("cancellation does not wait for a blocked read", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		reading, release := make(chan struct{}), make(chan struct{})
		defer close(release)
		done := make(chan error, 1)
		go func() {
			done <- readLivePackets(ctx, func() (gopacket.Packet, error) {
				close(reading)
				<-release
				return nil, io.EOF
			}, func(gopacket.Packet) {})
		}()
		<-reading
		cancel()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("cancelled capture did not stop")
		}
	})
}
