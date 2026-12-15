package shark_test

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/yaklang/shark"
	"github.com/yaklang/shark/internal/trafficfixture"
	"github.com/yaklang/shark/pcaputil"
)

// These are the five original enterprise captures in the pinned archive.
// Each file starts a fresh capture domain. Never concatenate TCP sequences.
// Keep the eager harness usable on the PR base for a like-for-like comparison.
func enterpriseCaptures(t testing.TB) [][]byte {
	t.Helper()
	files := make([][]byte, 5)
	for i := range files {
		path := fmt.Sprintf("testdata/enterprise-traffic-analysis/host-user-identification/Wireshark-tutorial-identifying-hosts-and-users-%d-of-5.pcap", i+1)
		raw, err := trafficfixture.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		files[i] = raw
	}
	return files
}

type replayCounts struct {
	packets, captured, input             uint64
	events, accepted, acceptedBytes, dns int
}

var enterpriseWant = replayCounts{
	packets: 14286, captured: 8333442, input: 6902896,
	events: 7392, accepted: 6050, acceptedBytes: 6246044, dns: 878,
}

func (r *replayCounts) observe(protocol, status string, length int) {
	r.events++
	if status == "decoded" || status == "deferred" {
		r.accepted++
		r.acceptedBytes += length
		if protocol == "dns" {
			r.dns++
		}
	}
}

func (r *replayCounts) capture(s pcaputil.TCPReassemblyStats) {
	r.packets += s.CapturedPackets
	r.captured += s.CapturedBytes
}

type replayFunc func([]byte, *replayCounts) (shark.Stats, error)

func benchmarkEnterprise(b *testing.B, run replayFunc) {
	b.StopTimer()
	files := enterpriseCaptures(b)
	batch := func() {
		var counts replayCounts
		for _, raw := range files {
			s, err := run(raw, &counts)
			if err != nil || s.BufferedBytes != 0 || s.CallbackPanics != 0 {
				b.Fatalf("replay: %v stats=%+v", err, s)
			}
			counts.input += s.InputBytes
		}
		if counts != enterpriseWant {
			b.Fatalf("unexpected traffic totals: %+v, want %+v", counts, enterpriseWant)
		}
	}
	batch() // check every workload before timing and warm immutable plans
	b.SetBytes(int64(enterpriseWant.captured))
	b.ReportAllocs()
	b.ResetTimer()
	b.StartTimer()
	for i := 0; i < b.N; i++ {
		batch()
	}
	b.StopTimer()
	perSecond := float64(b.N) / b.Elapsed().Seconds()
	b.ReportMetric(float64(enterpriseWant.packets)*perSecond, "packets/s")
	b.ReportMetric(float64(enterpriseWant.captured)*8*perSecond/1e6, "frame-Mbit/s")
	b.ReportMetric(float64(enterpriseWant.input)*8*perSecond/1e6, "input-Mbit/s")
	b.ReportMetric(float64(enterpriseWant.events)*perSecond, "events/s")
}

func BenchmarkEnterpriseReplay(b *testing.B) {
	benchmarkEnterprise(b, func(raw []byte, r *replayCounts) (shark.Stats, error) {
		return shark.Analyze(context.Background(), bytes.NewReader(raw), func(e *shark.Event) error {
			r.observe(e.Protocol, e.Status, e.Length)
			if e.Status == "decoded" && e.Fields == nil {
				return fmt.Errorf("missing %s fields", e.Protocol)
			}
			return nil
		}, pcaputil.WithTCPReassemblyWorkers(1), pcaputil.WithOnTCPReassemblyStats(r.capture))
	})
}

// Compare with the existing deferred API on exactly the same input. Retained
// events still include summaries, evidence and independent message bytes.
func BenchmarkEnterpriseDeferred(b *testing.B) {
	benchmarkEnterprise(b, func(raw []byte, r *replayCounts) (shark.Stats, error) {
		return shark.Analyze(context.Background(), bytes.NewReader(raw), func(e *shark.Event) error {
			r.observe(e.Protocol, e.Status, e.Length)
			return nil
		}, pcaputil.WithProtocolDeferred(true), pcaputil.WithTCPReassemblyWorkers(1), pcaputil.WithOnTCPReassemblyStats(r.capture))
	})
}
