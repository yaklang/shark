package sharkcli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/pcaputil"
)

func TestPcapngExportSetsNonZeroSnaplen(t *testing.T) {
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

		f, err := os.Open(out)
		require.NoError(t, err)
		defer f.Close()
		r, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
		require.NoError(t, err)
		iface, err := r.Interface(0)
		require.NoError(t, err)
		require.NotZero(t, iface.SnapLength)

		var got int
		require.NoError(t, pcaputil.OpenPcapFile(out, pcaputil.WithBPFFilter("udp"), pcaputil.WithEveryPacket(func(gopacket.Packet) { got++ })))
		require.Equal(t, 1, got)
	})

	t.Run("mixed-pcapng-to-pcapng", func(t *testing.T) {
		in := mixedCapture(t)
		out := filepath.Join(t.TempDir(), "mixed-out.pcapng")
		cfg := captureConfig{input: in, output: out}
		src, err := openCapture(cfg)
		require.NoError(t, err)
		defer src.Close()
		s := startCapture(context.Background(), src, cfg, false)
		for range s.packets {
		}
		require.NoError(t, s.result())

		f, err := os.Open(out)
		require.NoError(t, err)
		defer f.Close()
		r, err := pcapgo.NewNgReader(f, pcapgo.NgReaderOptions{WantMixedLinkType: true})
		require.NoError(t, err)
		for {
			_, _, err := r.ReadPacketData()
			if err != nil {
				break
			}
		}
		require.GreaterOrEqual(t, r.NInterfaces(), 2)
		for i := 0; i < r.NInterfaces(); i++ {
			iface, err := r.Interface(i)
			require.NoError(t, err)
			require.NotZero(t, iface.SnapLength, "interface %d must have non-zero snaplen", i)
		}
	})

	t.Run("pcapng-to-pcapng-readable-with-bpf", func(t *testing.T) {
		in := filepath.Join(t.TempDir(), "in.pcapng")
		fIn, err := os.Create(in)
		require.NoError(t, err)
		w, err := pcapgo.NewNgWriter(fIn, 1)
		require.NoError(t, err)
		pkt := dnsPacket(t)
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{CaptureLength: len(pkt), Length: len(pkt)}, pkt))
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
}
