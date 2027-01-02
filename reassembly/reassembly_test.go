package reassembly

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func feedTCP(p *TrafficPool, src, dst string, sport, dport uint16, seq uint32, syn, ack, fin bool, payload []byte, ts time.Time) {
	ip := &layers.IPv4{Version: 4, SrcIP: net.ParseIP(src).To4(), DstIP: net.ParseIP(dst).To4(), Protocol: layers.IPProtocolTCP}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Seq: seq, SYN: syn, ACK: ack, FIN: fin}
	tcp.Payload = payload
	p.Feed(nil, ip, tcp, ts)
}

func TestReassemblyOutOfOrderSequenceWrapAndTimestamps(t *testing.T) {
	var reassembled bytes.Buffer
	var closeReasons []TrafficFlowCloseReason
	var flow *TrafficFlow
	hooks := PoolHooks{
		OnFlowCreated: func(f *TrafficFlow) { flow = f },
		OnFlowClosed: func(reason TrafficFlowCloseReason, _ *TrafficFlow) {
			closeReasons = append(closeReasons, reason)
		},
		OnFrameReassembled: func(_ *TrafficFlow, _ *TrafficConnection, frame *TrafficFrame) {
			_, _ = reassembled.Write(frame.Payload)
		},
	}
	p := NewTrafficPoolWithOptions(context.Background(), TCPReassemblyOptions{Stream: true, MaxFrameBytes: 4}.WithReplayClock(true), hooks)
	defer p.Close()
	base := time.Unix(1700000000, 0)
	feedTCP(p, "192.0.2.1", "192.0.2.2", 40000, 80, 0xfffffffe, true, false, false, nil, base)
	// Out of order: seq 1 arrives before seq 0xffffffff (which crosses 32-bit wrap).
	feedTCP(p, "192.0.2.1", "192.0.2.2", 40000, 80, 1, false, true, false, []byte("cd"), base.Add(time.Millisecond))
	feedTCP(p, "192.0.2.1", "192.0.2.2", 40000, 80, 0xffffffff, false, true, false, []byte("ab"), base.Add(2*time.Millisecond))
	require.Equal(t, "abcd", reassembled.String())
	require.NotNil(t, flow)
	feedTCP(p, "192.0.2.1", "192.0.2.2", 40000, 80, 3, false, true, true, nil, base.Add(3*time.Millisecond))
	p.Close()
	require.NotEmpty(t, closeReasons)

	// Timestamp queue records byte-completion times when the readable stream exists.
	var tsFlow *TrafficFlow
	p2 := NewTrafficPoolWithOptions(context.Background(), TCPReassemblyOptions{}.WithReplayClock(true), PoolHooks{
		OnFlowCreated: func(f *TrafficFlow) { tsFlow = f },
	})
	defer p2.Close()
	feedTCP(p2, "192.0.2.1", "192.0.2.2", 40001, 80, 0xfffffffe, true, false, false, nil, base)
	feedTCP(p2, "192.0.2.1", "192.0.2.2", 40001, 80, 1, false, true, false, []byte("cd"), base.Add(time.Millisecond))
	feedTCP(p2, "192.0.2.1", "192.0.2.2", 40001, 80, 0xffffffff, false, true, false, []byte("ab"), base.Add(2*time.Millisecond))
	require.NotNil(t, tsFlow)
	require.Equal(t, base.Add(2*time.Millisecond), tsFlow.ClientConn.TimestampAt(2))
	require.Equal(t, base.Add(time.Millisecond), tsFlow.ClientConn.TimestampAt(3))
}

func TestReassemblyGapBudgetAndStreamSession(t *testing.T) {
	var closeReasons []TrafficFlowCloseReason
	var session *testSession
	hooks := PoolHooks{
		NewStreamSession: func(*TrafficFlow) StreamSession {
			session = &testSession{}
			return session
		},
		OnFlowClosed: func(reason TrafficFlowCloseReason, _ *TrafficFlow) {
			closeReasons = append(closeReasons, reason)
		},
	}
	p := NewTrafficPoolWithOptions(context.Background(), TCPReassemblyOptions{MaxPendingSegments: 4, MaxPendingBytes: 8}.WithReplayClock(true), hooks)
	defer p.Close()
	base := time.Unix(100, 0)
	feedTCP(p, "10.0.0.1", "10.0.0.2", 10000, 80, 100, true, false, false, nil, base)
	feedTCP(p, "10.0.0.1", "10.0.0.2", 10000, 80, 101, false, true, false, []byte("ok"), base.Add(time.Millisecond))
	// Leave an out-of-order gap and close: gap closure must notify the session.
	feedTCP(p, "10.0.0.1", "10.0.0.2", 10000, 80, 105, false, true, false, []byte("gap"), base.Add(2*time.Millisecond))
	p.Close()
	require.NotNil(t, session)
	require.True(t, session.incomplete)
	require.True(t, session.closed)
	require.NotEmpty(t, closeReasons)

	// A segment budget exhaustion closes the flow with resource-limit.
	p2 := NewTrafficPoolWithOptions(context.Background(), TCPReassemblyOptions{MaxPendingSegments: 1, AllowIncomplete: true}.WithReplayClock(true), PoolHooks{})
	defer p2.Close()
	feedTCP(p2, "10.0.0.1", "10.0.0.2", 10001, 80, 100, true, false, false, nil, base)
	feedTCP(p2, "10.0.0.1", "10.0.0.2", 10001, 80, 110, false, true, false, []byte("a"), base)
	feedTCP(p2, "10.0.0.1", "10.0.0.2", 10001, 80, 120, false, true, false, []byte("b"), base)
	var got []TrafficFlowCloseReason
	p2.SetOnFlowClosed(func(reason TrafficFlowCloseReason, _ *TrafficFlow) { got = append(got, reason) })
	feedTCP(p2, "10.0.0.1", "10.0.0.2", 10001, 80, 130, false, true, false, []byte("c"), base)
	p2.Close()
	all := append([]TrafficFlowCloseReason{}, got...)
	require.True(t, containsReason(all, TrafficFlowCloseReason_RESOURCE_LIMIT) || p2.Stats().ResourceLimitEvents > 0)
}

type testSession struct {
	frames     []byte
	incomplete bool
	closed     bool
}

func (s *testSession) Frame(_ int, frame *TrafficFrame) {
	s.frames = append(s.frames, frame.Payload...)
}
func (s *testSession) Incomplete(_ int, _ string, _ int, _ time.Time) {
	s.incomplete = true
}
func (s *testSession) Close(TrafficFlowCloseReason) { s.closed = true }
func (s *testSession) ApplicationProtocol() string  { return "" }

func containsReason(list []TrafficFlowCloseReason, want TrafficFlowCloseReason) bool {
	for _, r := range list {
		if r == want {
			return true
		}
	}
	return false
}

func TestReassemblyMultiWorkerDispatch(t *testing.T) {
	var delivered atomic.Int64
	var mu sync.Mutex
	seen := map[uint64]bool{}
	hooks := PoolHooks{
		OnFlowCreated: func(f *TrafficFlow) {
			mu.Lock()
			seen[f.Index] = true
			mu.Unlock()
		},
		OnFrameReassembled: func(_ *TrafficFlow, _ *TrafficConnection, frame *TrafficFrame) {
			delivered.Add(int64(len(frame.Payload)))
		},
	}
	p := NewTrafficPoolWithOptions(context.Background(), TCPReassemblyOptions{Workers: 4, Stream: true, MaxFrameBytes: 7, WorkerBatchPackets: 3, WorkerBatchBytes: 1024}.WithReplayClock(true), hooks)
	defer p.Close()
	p.StartWorkers()
	base := time.Unix(1700000000, 0)
	payload := []byte("0123456789abcdef")
	for i := 0; i < 32; i++ {
		src := net.IPv4(10, 0, byte(i), 1).To4()
		dst := net.IPv4(10, 0, byte(i), 2).To4()
		ip := &layers.IPv4{Version: 4, SrcIP: src, DstIP: dst, Protocol: layers.IPProtocolTCP}
		sport := uint16(20000 + i)
		p.Feed(nil, ip, &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: 80, Seq: 99, SYN: true}, base)
		for off := 0; off < len(payload); off += 4 {
			end := off + 4
			if end > len(payload) {
				end = len(payload)
			}
			tcp := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: 80, Seq: uint32(100 + off), ACK: true}
			tcp.Payload = payload[off:end]
			p.Feed(nil, ip, tcp, base.Add(time.Duration(off)*time.Millisecond))
		}
	}
	p.Close()
	require.EqualValues(t, 32*len(payload), delivered.Load())
	mu.Lock()
	require.Len(t, seen, 32)
	mu.Unlock()
	stats := p.Stats()
	require.Equal(t, stats.AcceptedPackets, stats.ProcessedPackets)
	_, _, flows := p.WorkerBudgetSnapshot()
	require.Zero(t, flows)
}

var _ = gopacket.CaptureInfo{}
