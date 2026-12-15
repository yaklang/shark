package sharkcli

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Exercise the original display path and the unfiltered counter on the
// same packets, including time-based publications and close diagnostics.
func TestStatisticsEnterpriseParity(t *testing.T) {
	run := func(path string, counts bool) []map[string]any {
		src, err := openOffline(path, "")
		require.NoError(t, err)
		defer src.Close()
		cfg := captureConfig{input: path, freezePacketFields: true, exportProtocolPublications: true, countOnly: counts, maxStreams: 256, streamBytes: defaultStreamBytes, retentionPackets: defaultPacketCapacity}
		stats, err := newTrafficStatistics([]string{"proto", "conv", "endpoints", "io"}, time.Second)
		require.NoError(t, err)
		ctx := context.Background()
		session := startCapture(ctx, src, cfg, false)
		defer session.Stop()
		var out bytes.Buffer
		require.NoError(t, runPlainAnalysis(ctx, session, &out, true, nil, plainAnalysisOptions{statistics: stats}))
		if counts {
			require.Nil(t, session.streams.history)
		}
		return analysisJSONRows(t, out.Bytes())
	}
	for i := 1; i <= 5; i++ {
		path := enterprisePCAP(t, i)
		full, counted := run(path, false), run(path, true)
		require.Len(t, full, 4)
		require.Len(t, counted, len(full))
		for j, report := range full {
			// Equally ranked endpoint rows need not depend on map iteration.
			require.Equal(t, report["kind"], counted[j]["kind"])
			require.ElementsMatch(t, report["rows"], counted[j]["rows"], "file %d %s", i, report["kind"])
		}
	}
}

func TestStatisticsStreamWindow(t *testing.T) {
	// The same stream/byte limits must evict the same observations even
	// though the statistics path stores no payload or prefix.
	makeStream := func(countOnly bool) *tcpStream {
		store := newStreamStore(4, 24<<10)
		store.countOnly = countOnly
		return &tcpStream{store: store}
	}
	full, counts := makeStream(false), makeStream(true)
	for i, n := range []int{400, 800, 17000, 4096, 30000, 100, 1024} {
		data := bytes.Repeat([]byte{0x61}, n)
		for _, r := range []*tcpStream{full, counts} {
			r.appendData(i/2%2, data, 0, time.Time{})
		}
		require.Equal(t, full.omitted, counts.omitted)
		require.Equal(t, full.retained, counts.retained)
		require.Equal(t, full.store.retained, counts.store.retained)
		require.Len(t, counts.chunks, len(full.chunks))
		for j, chunk := range counts.chunks {
			require.Equal(t, len(full.chunks[j].data), chunk.size)
			require.Nil(t, chunk.data)
		}
		for _, side := range counts.sides {
			require.Nil(t, side.prefix)
		}
	}
}
