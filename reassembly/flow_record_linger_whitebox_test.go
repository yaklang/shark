package reassembly

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/flowrecord"
)

func feedCloseTCP(p *TrafficPool, ts time.Time) {
	cIP, sIP := net.IPv4(192, 0, 2, 10), net.IPv4(198, 51, 100, 20)
	ipC := &layers.IPv4{Version: 4, IHL: 5, Length: 40, Protocol: layers.IPProtocolTCP, SrcIP: cIP, DstIP: sIP}
	ipS := &layers.IPv4{Version: 4, IHL: 5, Length: 40, Protocol: layers.IPProtocolTCP, SrcIP: sIP, DstIP: cIP}
	p.FeedEvidence(nil, ipC, &layers.TCP{SrcPort: 40000, DstPort: 80, Seq: 100, SYN: true}, CaptureEvidence{}, ts)
	p.FeedEvidence(nil, ipS, &layers.TCP{SrcPort: 80, DstPort: 40000, Seq: 500, Ack: 101, SYN: true, ACK: true}, CaptureEvidence{}, ts)
	p.FeedEvidence(nil, ipC, &layers.TCP{SrcPort: 40000, DstPort: 80, Seq: 101, Ack: 501, FIN: true, ACK: true}, CaptureEvidence{}, ts)
	p.FeedEvidence(nil, ipS, &layers.TCP{SrcPort: 80, DstPort: 40000, Seq: 501, Ack: 102, FIN: true, ACK: true}, CaptureEvidence{}, ts)
}

func TestLingeringBackingArrayClearedOnDetach(t *testing.T) {
	var emitted []*FlowRecord
	rec := flowrecord.NewRecorder(flowrecord.RecorderOptions{
		Replay:   true,
		Handlers: []func(*FlowRecord){func(r *FlowRecord) { emitted = append(emitted, r) }},
	})
	var flow *TrafficFlow
	opts := TCPReassemblyOptions{MaxFlows: 1}.WithReplayClock(true)
	p := NewTrafficPoolWithOptions(context.Background(), opts, PoolHooks{
		FlowRecorder:  rec,
		OnFlowCreated: func(f *TrafficFlow) { flow = f },
	})
	defer p.Close()

	feedCloseTCP(p, time.Unix(100, 0))
	require.NotNil(t, flow)
	pending := p.lingering
	require.Len(t, pending, 1)

	flow.Release()
	require.Len(t, emitted, 1)
	require.Equal(t, "fin", emitted[0].CloseReason)
	require.Empty(t, p.lingering)
	require.Nil(t, pending[0], "lingering backing array must not retain the detached flow")
}

func TestWorkerExpiryCallbackRunsOutsidePoolAndDispatcherLocks(t *testing.T) {
	entered, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	rec := flowrecord.NewRecorder(flowrecord.RecorderOptions{
		Handlers: []func(*FlowRecord){func(r *FlowRecord) {
			once.Do(func() { close(entered); <-resume })
		}},
	})
	opts := TCPReassemblyOptions{Workers: 2}
	p := NewTrafficPoolWithOptions(context.Background(), opts, PoolHooks{
		FlowRecorder: rec,
	})
	p.StartWorkers()
	defer p.Close()
	defer close(resume)

	// Feed directly onto one worker's pool so it enters the lingering heap.
	w := p.parallel.workers[0]
	feedCloseTCP(w.pool, time.Now().Add(time.Hour))

	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("live expiry did not fire for lingering worker record")
	}
	require.True(t, p.parallel.mu.TryLock(), "dispatcher lock must not be held during expiry callback")
	p.parallel.mu.Unlock()
	for _, worker := range p.parallel.workers {
		require.True(t, worker.pool.mu.TryLock(), "worker pool lock must not be held during expiry callback")
		worker.pool.mu.Unlock()
	}
	resume <- struct{}{}
}
