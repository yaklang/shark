package sharkcli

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
	"github.com/yaklang/shark/pcaputil"
)

func oversizedUDPPacket(t *testing.T, totalLen int) []byte {
	t.Helper()
	base := dnsPacket(t)
	require.Greater(t, totalLen, len(base))
	pkt := make([]byte, totalLen)
	copy(pkt, base)
	return pkt
}

func readAllCapturePackets(t *testing.T, path string) [][]byte {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()
	r, err := pcaputil.NewCaptureReader(f)
	require.NoError(t, err)
	var out [][]byte
	for {
		data, _, err := r.ReadPacketData()
		if err == io.EOF {
			return out
		}
		require.NoError(t, err)
		out = append(out, data)
	}
}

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

		pkts := readAllCapturePackets(t, out)
		require.Len(t, pkts, 1)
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

		pkts := readAllCapturePackets(t, out)
		require.Len(t, pkts, 3)
	})

	t.Run("pcapng-to-pcapng-roundtrip", func(t *testing.T) {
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

		f, err := os.Open(out)
		require.NoError(t, err)
		defer f.Close()
		r, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
		require.NoError(t, err)
		iface, err := r.Interface(0)
		require.NoError(t, err)
		require.NotZero(t, iface.SnapLength)

		pkts := readAllCapturePackets(t, out)
		require.Len(t, pkts, 1)
		require.Equal(t, pkt, pkts[0])
	})
}

func TestPcapngExportPreservesOversizedPackets(t *testing.T) {
	const oversizedLen = 300000
	big := oversizedUDPPacket(t, oversizedLen)

	t.Run("classic-oversized-initial-interface", func(t *testing.T) {
		in := filepath.Join(t.TempDir(), "big.pcap")
		var buf bytes.Buffer
		w := pcapgo.NewWriter(&buf)
		require.NoError(t, w.WriteFileHeader(oversizedLen, layers.LinkTypeEthernet))
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(big), Length: len(big)}, big))
		require.NoError(t, os.WriteFile(in, buf.Bytes(), 0o600))

		out := filepath.Join(t.TempDir(), "big-out.pcapng")
		cfg := captureConfig{input: in, output: out}
		src, err := openCapture(cfg)
		require.NoError(t, err)
		defer src.Close()
		s := startCapture(context.Background(), src, cfg, false)
		for range s.packets {
		}
		require.NoError(t, s.result())

		pkts := readAllCapturePackets(t, out)
		require.Len(t, pkts, 1)
		require.Len(t, pkts[0], oversizedLen)
		require.Equal(t, big, pkts[0])
	})

	t.Run("pcapng-oversized-initial-interface", func(t *testing.T) {
		in := filepath.Join(t.TempDir(), "big.pcapng")
		fIn, err := os.Create(in)
		require.NoError(t, err)
		w, err := pcapgo.NewNgWriter(fIn, layers.LinkTypeEthernet)
		require.NoError(t, err)
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(big), Length: len(big)}, big))
		require.NoError(t, w.Flush())
		require.NoError(t, fIn.Close())

		out := filepath.Join(t.TempDir(), "big-reexport.pcapng")
		cfg := captureConfig{input: in, output: out}
		src, err := openCapture(cfg)
		require.NoError(t, err)
		defer src.Close()
		s := startCapture(context.Background(), src, cfg, false)
		for range s.packets {
		}
		require.NoError(t, s.result())

		pkts := readAllCapturePackets(t, out)
		require.Len(t, pkts, 1)
		require.Len(t, pkts[0], oversizedLen)
		require.Equal(t, big, pkts[0])
	})

	t.Run("pcapng-small-then-oversized-same-interface", func(t *testing.T) {
		small := dnsPacket(t)
		in := filepath.Join(t.TempDir(), "grow.pcapng")
		fIn, err := os.Create(in)
		require.NoError(t, err)
		w, err := pcapgo.NewNgWriter(fIn, layers.LinkTypeEthernet)
		require.NoError(t, err)
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(small), Length: len(small)}, small))
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1700000001, 0), CaptureLength: len(big), Length: len(big)}, big))
		require.NoError(t, w.Flush())
		require.NoError(t, fIn.Close())

		out := filepath.Join(t.TempDir(), "grow-out.pcapng")
		cfg := captureConfig{input: in, output: out}
		src, err := openCapture(cfg)
		require.NoError(t, err)
		defer src.Close()
		s := startCapture(context.Background(), src, cfg, false)
		for range s.packets {
		}
		require.NoError(t, s.result())

		pkts := readAllCapturePackets(t, out)
		require.Len(t, pkts, 2)
		require.Equal(t, small, pkts[0])
		require.Equal(t, big, pkts[1])
	})

	t.Run("pcapng-oversized-added-interface", func(t *testing.T) {
		small := dnsPacket(t)
		bigRaw := big[14:]
		in := filepath.Join(t.TempDir(), "mixed-big.pcapng")
		fIn, err := os.Create(in)
		require.NoError(t, err)
		w, err := pcapgo.NewNgWriter(fIn, layers.LinkTypeEthernet)
		require.NoError(t, err)
		rawIdx, err := w.AddInterface(pcapgo.NgInterface{LinkType: layers.LinkTypeRaw})
		require.NoError(t, err)
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(small), Length: len(small)}, small))
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1700000001, 0), CaptureLength: len(bigRaw), Length: len(bigRaw), InterfaceIndex: rawIdx}, bigRaw))
		require.NoError(t, w.Flush())
		require.NoError(t, fIn.Close())

		out := filepath.Join(t.TempDir(), "mixed-big-out.pcapng")
		cfg := captureConfig{input: in, output: out}
		src, err := openCapture(cfg)
		require.NoError(t, err)
		defer src.Close()
		s := startCapture(context.Background(), src, cfg, false)
		for range s.packets {
		}
		require.NoError(t, s.result())

		pkts := readAllCapturePackets(t, out)
		require.Len(t, pkts, 2)
		require.Equal(t, small, pkts[0])
		require.Equal(t, bigRaw, pkts[1])
	})

	t.Run("pcapng-empty-export-valid", func(t *testing.T) {
		in := filepath.Join(t.TempDir(), "empty.pcap")
		var buf bytes.Buffer
		w := pcapgo.NewWriter(&buf)
		require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
		require.NoError(t, os.WriteFile(in, buf.Bytes(), 0o600))

		out := filepath.Join(t.TempDir(), "empty-out.pcapng")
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
		r, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
		require.NoError(t, err)
		iface, err := r.Interface(0)
		require.NoError(t, err)
		require.NotZero(t, iface.SnapLength)
		require.Empty(t, readAllCapturePackets(t, out))
	})

	t.Run("unrepresentable-packet-length-errors", func(t *testing.T) {
		_, err := pcapngSnaplenForPacket(65535, maxPcapngPacketBytes+1)
		require.Error(t, err)
		require.ErrorContains(t, err, "exceeds pcapng block limit")

		tooBig := make([]byte, maxPcapngPacketBytes+1)
		src := &captureSource{
			reader:  &slicePacketReader{packets: []rawCaptureRecord{{data: tooBig, ci: gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(tooBig), Length: len(tooBig)}}}},
			snaplen: defaultPcapngSnaplen,
			link:    layers.LinkTypeEthernet,
			offline: true,
		}
		outNg := filepath.Join(t.TempDir(), "too-big.pcapng")
		s := startCapture(context.Background(), src, captureConfig{output: outNg}, false)
		for range s.packets {
		}
		require.ErrorContains(t, s.result(), "exceeds pcapng block limit")

		exceedsClassic := oversizedUDPPacket(t, 512)
		srcClassic := &captureSource{
			reader:  &slicePacketReader{packets: []rawCaptureRecord{{data: exceedsClassic, ci: gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(exceedsClassic), Length: len(exceedsClassic)}}}},
			snaplen: 256,
			link:    layers.LinkTypeEthernet,
			offline: true,
		}
		outPcap := filepath.Join(t.TempDir(), "too-big.pcap")
		sClassic := startCapture(context.Background(), srcClassic, captureConfig{output: outPcap}, false)
		for range sClassic.packets {
		}
		require.ErrorContains(t, sClassic.result(), "exceeds PCAP snaplen")
	})
}

type rawCaptureRecord struct {
	data []byte
	ci   gopacket.CaptureInfo
}

type slicePacketReader struct {
	packets []rawCaptureRecord
	idx     int
}

func (r *slicePacketReader) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	if r.idx >= len(r.packets) {
		return nil, gopacket.CaptureInfo{}, io.EOF
	}
	rec := r.packets[r.idx]
	r.idx++
	return rec.data, rec.ci, nil
}
