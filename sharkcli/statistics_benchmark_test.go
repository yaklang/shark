package sharkcli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/yaklang/shark/internal/trafficfixture"
)

func enterprisePCAP(t testing.TB, index int) string {
	t.Helper()
	name := fmt.Sprintf("testdata/enterprise-traffic-analysis/host-user-identification/Wireshark-tutorial-identifying-hosts-and-users-%d-of-5.pcap", index)
	root, err := trafficfixture.RepositoryRoot()
	if err != nil {
		t.Fatal(err)
	}
	path, err := trafficfixture.Materialize(filepath.Join(root, name), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// BenchmarkEnterpriseStatistics includes opening and reading each capture,
// application parsing, frame attribution and writing the protocol report.
// It excludes executable startup and extraction of the archived fixtures.
func BenchmarkEnterpriseStatistics(b *testing.B) {
	b.StopTimer()
	const packets, captured = 14286, 8333442
	var files [5]string
	var reports [5][]byte
	var frames, size, events, accepted uint64
	var out bytes.Buffer
	run := func(path string) []byte {
		out.Reset()
		if err := invoke(&out, "-r", path, "--stats", "proto", "--json"); err != nil {
			b.Fatal(err)
		}
		return out.Bytes()
	}
	for i := range files {
		files[i] = enterprisePCAP(b, i+1)
		reports[i] = bytes.Clone(run(files[i]))
		var report struct {
			Rows []protocolCount `json:"rows"`
		}
		if err := json.Unmarshal(reports[i], &report); err != nil {
			b.Fatal(err)
		}
		for _, row := range report.Rows {
			if row.Protocol == "ethernet" {
				frames += row.Frames
				size += row.Bytes
			}
			events += row.PDUs
			accepted += row.Statuses["decoded"]
		}
	}
	if frames != packets || size != captured || events != 7392 || accepted != 6057 {
		b.Fatalf("stats totals: frames=%d bytes=%d events=%d decoded=%d", frames, size, events, accepted)
	}
	b.ReportAllocs()
	b.SetBytes(captured)
	b.ResetTimer()
	b.StartTimer()
	for i := 0; i < b.N; i++ {
		for j, path := range files {
			if !bytes.Equal(run(path), reports[j]) {
				b.Fatalf("capture %d protocol report changed", j+1)
			}
		}
	}
	b.StopTimer()
	rate := float64(b.N) / b.Elapsed().Seconds()
	b.ReportMetric(packets*rate, "packets/s")
	b.ReportMetric(captured*8*rate/1e6, "frame-Mbit/s")
}
