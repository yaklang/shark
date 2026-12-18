package pcaputil

import (
	"context"
	"encoding/binary"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
)

// BenchmarkTrafficPoolMillionFlows opens one million concurrent TCP flows with
// an Ethernet SYN each, then closes the pool. It reports retained heap per
// open flow and the create/close cost per flow.
func BenchmarkTrafficPoolMillionFlows(b *testing.B) {
	// Stream is the mode protocol analysis uses; full stream keeps a readable copy.
	b.Run("stream", func(b *testing.B) { benchmarkMillionFlows(b, true) })
	b.Run("full-stream", func(b *testing.B) { benchmarkMillionFlows(b, false) })
}

func benchmarkMillionFlows(b *testing.B, stream bool) {
	const flows = 1 << 20
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	ts := time.Unix(1700000000, 0)
	var created, closed time.Duration
	var retained uint64
	b.ReportAllocs()
	for n := 0; n < b.N; n++ {
		p := newTrafficPool(context.Background(), TCPReassemblyOptions{Stream: stream, MaxFlows: flows, captureReplay: true, disableIdleExpiry: true})
		ip := &layers.IPv4{SrcIP: make(net.IP, 4), DstIP: net.IPv4(10, 255, 0, 1).To4()}
		tcp := &layers.TCP{DstPort: 443, SYN: true}
		before := heapInUse()
		start := time.Now()
		for i := 0; i < flows; i++ {
			binary.BigEndian.PutUint32(ip.SrcIP, 0x0a000000|uint32(i>>6))
			tcp.SrcPort = layers.TCPPort(1024 + i&63)
			p.Feed(eth, ip, tcp, ts)
		}
		created += time.Since(start)
		if got := p.flowCache.Count(); got != flows {
			b.Fatalf("open flows = %d", got)
		}
		retained += heapInUse() - before
		start = time.Now()
		p.Close()
		closed += time.Since(start)
		runtime.KeepAlive(p)
	}
	total := float64(b.N * flows)
	b.ReportMetric(float64(retained)/total, "B/flow")
	b.ReportMetric(float64(created.Nanoseconds())/total, "ns/create")
	b.ReportMetric(float64(closed.Nanoseconds())/total, "ns/close")
}

func heapInUse() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}
