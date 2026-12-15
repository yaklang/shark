package shark_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"

	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"
)

func query(t testing.TB) []byte {
	t.Helper()
	b, err := hex.DecodeString("123401000001000000000000076578616d706c6503636f6d0000010001")
	require.NoError(t, err)
	return b
}

func TestStructuredAndBinary(t *testing.T) {
	msg := query(t)
	result, err := shark.ParseStructured(msg, "application-layer.dns", "DNS")
	require.NoError(t, err)
	require.Contains(t, result["fields"], "Questions")
	_, err = shark.ParseStructured(msg[:15], "application-layer.dns", "DNS")
	require.Error(t, err)
	node, err := shark.ParseBinary(bytes.NewReader(msg), "application-layer.dns", "DNS")
	require.NoError(t, err)
	require.NotNil(t, node)
	entries := shark.Protocols()
	require.NotEmpty(t, entries)
	entries[0].Name = "changed"
	require.NotEqual(t, "changed", shark.Protocols()[0].Name)
}
func TestSessions(t *testing.T) {
	tcp, err := shark.NewSession("tcp", 45000, 80, shark.Budget{})
	require.NoError(t, err)
	ts := time.Unix(42, 0)
	first := tcp.Feed(0, ts, []byte("GET / HTTP/1.1\r\nHost: exa"))
	require.Empty(t, first.Events)
	second := tcp.Feed(0, ts, []byte("mple.com\r\n\r\n"))
	require.Len(t, second.Events, 1)
	require.Equal(t, "http", second.Events[0].Protocol)
	require.Equal(t, "decoded", second.Events[0].Status)
	tcp.Close("eof")
	udp, err := shark.NewSession("udp", 45000, 53, shark.Budget{})
	require.NoError(t, err)
	result := udp.Feed(0, ts, query(t))
	require.Len(t, result.Events, 1)
	require.Equal(t, "dns", result.Events[0].Protocol)
	udp.Close("eof")
	_, err = shark.NewSession("bogus", 0, 0, shark.Budget{})
	require.Error(t, err)
}

func capture(t *testing.T, ng bool) []byte { return dnsCapture(t, ng, 2) }

func dnsCapture(t testing.TB, ng bool, count int) []byte {
	t.Helper()
	var buf bytes.Buffer
	var writer interface {
		WritePacket(gopacket.CaptureInfo, []byte) error
	}
	if ng {
		w, err := pcapgo.NewNgWriter(&buf, layers.LinkTypeEthernet)
		require.NoError(t, err)
		writer = w
	} else {
		w := pcapgo.NewWriter(&buf)
		require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
		writer = w
	}
	// Fixed Ethernet, IPv4 and UDP headers enclosing an example.com DNS query.
	headers, err := hex.DecodeString("060708090a0b000102030405080045000039000000004011f6b0c0000201c0000202afc8003500250000")
	require.NoError(t, err)
	pkt := append(headers, query(t)...)
	for i := 0; i < count; i++ {
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(int64(42+i), 0), Length: len(pkt), CaptureLength: len(pkt)}, pkt))
	}
	if w, ok := writer.(*pcapgo.NgWriter); ok {
		require.NoError(t, w.Flush())
	}
	return buf.Bytes()
}

func TestAnalyze(t *testing.T) {
	ctx := context.Background()
	for _, ng := range []bool{false, true} {
		data := capture(t, ng)
		var events []*shark.Event
		stats, err := shark.Analyze(ctx, bytes.NewReader(data), func(e *shark.Event) error { events = append(events, e); return nil }, pcaputil.WithTCPReassemblyWorkers(2))
		require.NoError(t, err)
		require.EqualValues(t, 2, stats.Decoded)
		require.Len(t, events, 2)
		require.Equal(t, "dns", events[0].Protocol)
		require.NotEmpty(t, events[0].Fields)
		require.Equal(t, query(t), events[0].Raw)
		stats, err = shark.Analyze(ctx, bytes.NewReader(data), nil)
		require.NoError(t, err)
		require.EqualValues(t, 2, stats.Decoded)
		stop := errors.New("consumer done")
		calls := 0
		_, err = shark.Analyze(ctx, bytes.NewReader(data), func(*shark.Event) error { calls++; return stop })
		require.ErrorIs(t, err, stop)
		require.Equal(t, 1, calls)
		_, err = shark.Analyze(ctx, bytes.NewReader(data[:len(data)-1]), nil)
		require.Error(t, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err := shark.Analyze(canceled, bytes.NewReader(nil), nil)
	require.ErrorIs(t, err, context.Canceled)
}

func BenchmarkDNSStructured(b *testing.B) {
	msg := query(b)
	b.SetBytes(int64(len(msg)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		v, err := shark.ParseStructured(msg, "application-layer.dns", "DNS")
		if err != nil || v["fields"] == nil {
			b.Fatal(err)
		}
	}
}

// Count application bytes, excluding the pcap and link/transport headers.
func BenchmarkDNSReplay(b *testing.B) {
	const n = 1024
	data := dnsCapture(b, false, n)
	b.SetBytes(int64(n * len(query(b))))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		events := 0
		stats, err := shark.Analyze(context.Background(), bytes.NewReader(data), func(e *shark.Event) error {
			if e.Protocol == "dns" && e.Status == "decoded" && e.Fields != nil {
				events++
			}
			return nil
		}, pcaputil.WithTCPReassemblyWorkers(1))
		if err != nil || events != n || stats.Decoded != n {
			b.Fatal(err, events, stats.Decoded)
		}
	}
	b.StopTimer()
	perSec := float64(b.N) / b.Elapsed().Seconds()
	// The generator uses classic pcap with 24-byte file and 16-byte record headers.
	frameBytes := len(data) - 24 - 16*n
	b.ReportMetric(float64(frameBytes)*8*perSec/1e6, "frame-Mbit/s")
	b.ReportMetric(n*perSec, "packets/s")
}
