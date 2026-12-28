package pcaputil

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestFlowRecordReplayDeadlines(t *testing.T) {
	const c, s = "192.0.2.10", "198.51.100.20"
	w, records := recordAnalyzer(t, false)
	defer w.a.Close()
	w.now = time.Unix(2000, 0)
	w.closeTCP(c, s)
	w.now = time.Unix(100, 0)
	w.closeTCP("192.0.2.11", s)
	w.now = time.Unix(600, 0)
	w.tcp(c, s, 41000, 80, 7, 0, "S", "")
	require.Len(t, *records, 1)
	require.Equal(t, "192.0.2.11", (*records)[0].SrcIP)

	w.now = time.Unix(3000, 0)
	w.vlan = 42
	w.closeTCP(c, s)
	require.Len(t, *records, 1, "another capture domain cannot advance this clock")
	w.tcp(c, s, 40000, 80, 102, 502, "A", "")
	require.Len(t, *records, 2)
	require.Equal(t, uint16(42), (*records)[1].VLAN)
	require.Empty(t, w.a.pool.replayRecords)
	w.vlan = 0
	w.tcp(c, s, 41000, 80, 7, 0, "S", "")
	require.Len(t, *records, 3)
	require.Equal(t, c, (*records)[2].SrcIP)
}

func TestFlowRecordDetach(t *testing.T) {
	const c, s = "192.0.2.10", "198.51.100.20"
	for _, action := range []string{"release", "reuse", "evict", "ack"} {
		t.Run(action, func(t *testing.T) {
			var flow *TrafficFlow
			w, records := recordAnalyzer(t, false, WithTCPReassemblyOptions(TCPReassemblyOptions{MaxFlows: 1}),
				WithOnTrafficFlowCreated(func(f *TrafficFlow) { flow = f }))
			defer w.a.Close()
			w.closeTCP(c, s)
			pending := w.a.pool.lingering
			require.Len(t, pending, 1)
			w.now = w.now.Add(-990 * time.Millisecond)
			switch action {
			case "release":
				flow.Release()
			case "reuse":
				w.tcp(c, s, 40000, 80, 700, 0, "S", "")
			case "evict":
				w.tcp(c, s, 41000, 80, 700, 0, "S", "")
			case "ack":
				w.tcp(c, s, 40000, 80, 102, 502, "A", "")
			}
			require.Len(t, *records, 1)
			require.Equal(t, "fin", (*records)[0].CloseReason)
			require.Empty(t, w.a.pool.lingering)
			require.Nil(t, pending[0], "the backing array must not retain the flow")
			require.NoError(t, w.a.Close())
			for _, r := range (*records)[1:] {
				require.NotEqual(t, "fin", r.CloseReason)
			}
		})
	}
}

func TestFlowRecordLiveClockSkew(t *testing.T) {
	const c, s = "192.0.2.10", "198.51.100.20"
	for _, workers := range []int{1, 2} {
		records := make(chan *FlowRecord, 2)
		a, err := NewPacketAnalyzer(WithTCPReassemblyWorkers(workers), WithOnFlowRecord(func(r *FlowRecord) { records <- r }))
		require.NoError(t, err)
		defer a.Close()
		w := recordWire{t: t, a: a, now: time.Now().Add(-time.Hour)}
		w.closeTCP(c, s)
		a.pool.synchronizeProtocolContext()
		select {
		case <-records:
			t.Fatalf("workers=%d: expired on a past timestamp", workers)
		case <-time.After(30 * time.Millisecond):
		}
		w.now = time.Now().Add(time.Hour)
		w.tcp(c, s, 40000, 80, 102, 502, "A", "")
		require.NoError(t, a.Close())
		require.Len(t, records, 1)
		r := <-records
		require.Equal(t, [2]uint64{4, 2}, r.Packets)
		require.Equal(t, w.now.UnixNano(), r.LastSeenNs)
	}
}

func TestFlowRecordWorkerExpiryClose(t *testing.T) {
	entered, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var calls int
	a, err := NewPacketAnalyzer(WithTCPReassemblyWorkers(2), WithOnFlowRecord(func(r *FlowRecord) {
		calls++
		once.Do(func() { close(entered); <-resume })
	}))
	require.NoError(t, err)
	defer a.Close()
	defer close(resume)
	w := recordWire{t: t, a: a, now: time.Now().Add(time.Hour)}
	w.closeTCP("192.0.2.10", "198.51.100.20")
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("future packet time stalled live expiry")
	}
	d := a.pool.parallel
	require.True(t, d.mu.TryLock())
	d.mu.Unlock()
	for _, worker := range d.workers {
		require.True(t, worker.pool.mu.TryLock())
		worker.pool.mu.Unlock()
	}
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { done <- a.Close() }()
	}
	select {
	case <-done:
		t.Fatal("Close returned during callback")
	case <-time.After(20 * time.Millisecond):
	}
	resume <- struct{}{}
	require.NoError(t, <-done)
	require.NoError(t, <-done)
	require.Equal(t, 1, calls)
}

func TestFlowRecordLimitsWithoutHandler(t *testing.T) {
	a, err := NewPacketAnalyzer(WithCaptureReplayClock(), WithFlowRecordLimits(FlowRecordLimits{MaxFlows: 1}), WithOnProtocolMessage(func(*ProtocolEvent) {}))
	require.NoError(t, err)
	defer a.Close()
	w := recordWire{t: t, a: a, now: time.Unix(100, 0)}
	w.closeTCP("192.0.2.10", "198.51.100.20")
	require.Empty(t, a.pool.lingering)
}
