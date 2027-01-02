package reassembly

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func reassemblyClockPoolFeed(p *TrafficPool, domain CaptureDomain, port uint16, seq uint32, syn bool, data string, ts time.Time) {
	ip := &layers.IPv4{Version: 4, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(port), DstPort: 65001, Seq: seq, SYN: syn, ACK: !syn}
	tcp.Payload = []byte(data)
	p.FeedEvidence(nil, ip, tcp, CaptureEvidence{Ref: PacketReference{Number: uint64(seq) + 1, Domain: domain}}, ts)
}

func TestCaptureIdleDomainIsolationLateTimeAndBounds(t *testing.T) {
	p := newTrafficPool(context.Background(), TCPReassemblyOptions{Stream: true, AllowIncomplete: true, IdleTimeout: 10 * time.Second, MaxFlows: 3, captureReplay: true})
	defer p.Close()
	a, b := CaptureDomain{Interface: 0}, CaptureDomain{Interface: 1}
	reassemblyClockPoolFeed(p, a, 50001, 99, true, "", time.Unix(100, 0))
	var first *TrafficFlow
	for _, entry := range p.flowCache.items {
		first = entry
	}
	require.NotNil(t, first)
	reassemblyClockPoolFeed(p, b, 50001, 99, true, "", time.Unix(10000, 0))
	reassemblyClockPoolFeed(p, a, 50001, 100, false, "abc", time.Unix(105, 0))
	require.Same(t, first, p.flowCache.items[first.key], "another interface's future clock cannot expire this observed sender")
	reassemblyClockPoolFeed(p, a, 50002, 199, true, "", time.Unix(109, 0))
	reassemblyClockPoolFeed(p, a, 50001, 103, false, "", time.Unix(101, 0))
	require.Equal(t, time.Unix(105, 0), first.seen, "a late timestamp must neither rewind nor refresh to the domain watermark")
	reassemblyClockPoolFeed(p, a, 50002, 200, false, "", time.Unix(116, 0))
	require.Nil(t, p.flowCache.items[first.key], "expiry uses actual last captured time, not the late record's processing position")
	require.Len(t, p.flowCache.captureDomains, 2)
	reassemblyClockPoolFeed(p, CaptureDomain{Interface: 2}, 50003, 299, true, "", time.Unix(100, 0))
	reassemblyClockPoolFeed(p, CaptureDomain{Interface: 3}, 50004, 399, true, "", time.Unix(100, 0))
	require.LessOrEqual(t, len(p.flowCache.captureDomains), p.flowCache.Count())
	require.LessOrEqual(t, p.flowCache.Count(), 3, "offline clocks must not remove the global capacity bound")
	p.Close()
	require.Empty(t, p.flowCache.captureDomains)
}

func TestUnknownCaptureTimeDoesNotInventWallClock(t *testing.T) {
	p := newTrafficPool(context.Background(), TCPReassemblyOptions{Stream: true, captureReplay: true, IdleTimeout: time.Second})
	defer p.Close()
	var times []time.Time
	p.AddFrameArrivedHandler(func(_ *TrafficFlow, _ *TrafficConnection, f *TrafficFrame) { times = append(times, f.Timestamp) })
	reassemblyClockPoolFeed(p, CaptureDomain{}, 50001, 99, true, "", time.Time{})
	reassemblyClockPoolFeed(p, CaptureDomain{}, 50001, 100, false, "abc", time.Time{})
	require.Equal(t, []time.Time{{}}, times)
	reassemblyClockPoolFeed(p, CaptureDomain{}, 50002, 99, true, "", time.Unix(100, 0))
	require.Equal(t, 2, p.flowCache.Count(), "an unknown timestamp cannot be proven idle by wall-clock age")
	require.Len(t, p.flowCache.captureDomains, 1)
	require.Len(t, p.flowCache.captureDomains[CaptureDomain{}].expiry, 1, "only timestamped entries enter the expiry heap")
}
