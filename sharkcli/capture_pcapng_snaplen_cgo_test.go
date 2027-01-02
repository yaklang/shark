//go:build cgo

package sharkcli

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/pcaputil"
)

func TestPcapngExportReadableWithNativeBPF(t *testing.T) {
	t.Run("classic-to-pcapng", func(t *testing.T) {
		in := fixture(t, "input.pcap", dnsPacket(t))
		out := filepath.Join(t.TempDir(), "out.pcapng")
		cfg := captureConfig{input: in, output: out, snaplen: 65535}
		src, err := openCapture(cfg)
		require.NoError(t, err)
		defer src.Close()
		s := startCapture(context.Background(), src, cfg, false)
		for range s.packets {
		}
		require.NoError(t, s.result())

		var got int
		require.NoError(t, pcaputil.OpenPcapFile(out, pcaputil.WithBPFFilter("udp"), pcaputil.WithEveryPacket(func(gopacket.Packet) { got++ })))
		require.Equal(t, 1, got)
	})

	t.Run("pcapng-to-pcapng", func(t *testing.T) {
		in := filepath.Join(t.TempDir(), "in.pcapng")
		fIn, err := os.Create(in)
		require.NoError(t, err)
		w, err := pcapgo.NewNgWriter(fIn, layers.LinkTypeEthernet)
		require.NoError(t, err)
		pkt := dnsPacket(t)
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(pkt), Length: len(pkt)}, pkt))
		require.NoError(t, w.Flush())
		require.NoError(t, fIn.Close())

		out := filepath.Join(t.TempDir(), "reexport.pcapng")
		cfg := captureConfig{input: in, output: out}
		src, err := openCapture(cfg)
		require.NoError(t, err)
		defer src.Close()
		s := startCapture(context.Background(), src, cfg, false)
		for range s.packets {
		}
		require.NoError(t, s.result())

		var got int
		require.NoError(t, pcaputil.OpenPcapFile(out, pcaputil.WithBPFFilter("udp"), pcaputil.WithEveryPacket(func(gopacket.Packet) { got++ })))
		require.Equal(t, 1, got)
	})

	t.Run("oversized-pcapng-readable-with-bpf", func(t *testing.T) {
		const oversizedLen = 300000
		big := oversizedUDPPacket(t, oversizedLen)
		in := filepath.Join(t.TempDir(), "big.pcapng")
		fIn, err := os.Create(in)
		require.NoError(t, err)
		w, err := pcapgo.NewNgWriter(fIn, layers.LinkTypeEthernet)
		require.NoError(t, err)
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(big), Length: len(big)}, big))
		require.NoError(t, w.Flush())
		require.NoError(t, fIn.Close())

		out := filepath.Join(t.TempDir(), "big-out.pcapng")
		cfg := captureConfig{input: in, output: out}
		src, err := openCapture(cfg)
		require.NoError(t, err)
		defer src.Close()
		s := startCapture(context.Background(), src, cfg, false)
		for range s.packets {
		}
		require.NoError(t, s.result())

		var got int
		var gotLen int
		require.NoError(t, pcaputil.OpenPcapFile(out, pcaputil.WithBPFFilter("udp"), pcaputil.WithEveryPacket(func(pkt gopacket.Packet) {
			got++
			gotLen = len(pkt.Data())
		})))
		require.Equal(t, 1, got)
		require.Equal(t, oversizedLen, gotLen)
	})
}
