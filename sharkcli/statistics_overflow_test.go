package sharkcli

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestStatisticsCardinalityOverflowDegradesGracefully(t *testing.T) {
	t.Run("ConvOverflowPreservesProtoAndReportsOmitted", func(t *testing.T) {
		s, err := newTrafficStatistics([]string{"proto", "conv"}, time.Second)
		require.NoError(t, err)

		base := time.Unix(1700000000, 0).UTC()
		const total = maxStatisticsEntries + 4
		for i := 0; i < total; i++ {
			row := packetSummary{
				Time:           base,
				Transport:      "udp",
				Protocol:       "udp",
				Layers:         []string{"udp"},
				Source:         fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff),
				SourcePort:     uint16(10000 + (i % 50000)),
				Destination:    "192.0.2.1",
				DestinationPort: 53,
				CapturedLength: 100,
			}
			require.NoError(t, s.add(row))
		}
		require.Equal(t, maxStatisticsEntries, len(s.conversations))

		var jsonBuf bytes.Buffer
		require.NoError(t, s.write(&jsonBuf, true))
		rows := analysisJSONRows(t, jsonBuf.Bytes())
		require.Len(t, rows, 2)

		var protoRec, convRec map[string]any
		for _, r := range rows {
			switch r["kind"] {
			case "proto":
				protoRec = r
			case "conv":
				convRec = r
			}
		}
		require.NotNil(t, protoRec)
		require.NotNil(t, convRec)

		// proto is bounded by protocol enum and must not be marked truncated.
		require.NotContains(t, protoRec, "cardinality_truncated")
		require.NotContains(t, protoRec, "omitted")

		// conv must report cardinality_truncated and exact overflow accounting.
		require.Equal(t, true, convRec["cardinality_truncated"])
		omitted, ok := convRec["omitted"].(map[string]any)
		require.True(t, ok)
		require.EqualValues(t, 4, omitted["observations"])
		require.EqualValues(t, 4, omitted["packets"])
		require.EqualValues(t, 400, omitted["bytes"])

		var textBuf bytes.Buffer
		require.NoError(t, s.write(&textBuf, false))
		require.Contains(t, textBuf.String(), "(cardinality capped at 65536 total entries; omitted 4 observations / 400 bytes)")
	})

	t.Run("EndpointsOverflowAvoidsDoubleCountingBytes", func(t *testing.T) {
		s, err := newTrafficStatistics([]string{"endpoints"}, time.Second)
		require.NoError(t, err)

		base := time.Unix(1700000000, 0).UTC()
		// Insert exactly 65536 unique endpoints (32768 packets x 2 distinct endpoints each).
		for i := 0; i < maxStatisticsEntries/2; i++ {
			row := packetSummary{
				Time:           base,
				Source:         fmt.Sprintf("10.0.%d.%d", (i>>8)&0xff, i&0xff),
				Destination:    fmt.Sprintf("10.1.%d.%d", (i>>8)&0xff, i&0xff),
				CapturedLength: 64,
			}
			require.NoError(t, s.add(row))
		}
		require.Equal(t, maxStatisticsEntries, len(s.endpoints))

		// Before overflow, output must stay free of truncation markers.
		var cleanJSON bytes.Buffer
		require.NoError(t, s.write(&cleanJSON, true))
		cleanRows := analysisJSONRows(t, cleanJSON.Bytes())
		require.Len(t, cleanRows, 1)
		require.NotContains(t, cleanRows[0], "cardinality_truncated")
		require.NotContains(t, cleanRows[0], "omitted")

		// One more packet with 2 unseen endpoints: 2 omitted observations, 1 omitted packet, 128 omitted bytes.
		require.NoError(t, s.add(packetSummary{
			Time:           base,
			Source:         "198.51.100.1",
			Destination:    "198.51.100.2",
			CapturedLength: 128,
		}))
		require.Equal(t, maxStatisticsEntries, len(s.endpoints))
		require.Equal(t, uint64(2), s.endpointOmitted.Observations)
		require.Equal(t, uint64(1), s.endpointOmitted.Packets)
		require.Equal(t, uint64(128), s.endpointOmitted.Bytes)
	})
}
