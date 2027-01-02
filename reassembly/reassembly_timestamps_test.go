package reassembly

import (
	"bytes"
	"context"
	"io"
	"math"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
)

// feedTimestampSegments delivers n one-byte segments, one second apart.
func feedTimestampSegments(t *testing.T, n int, each func(*TrafficConnection)) *TrafficConnection {
	t.Helper()
	p := NewTrafficPool(context.Background())
	t.Cleanup(p.Close)
	var flow *TrafficFlow
	p.SetOnFlowCreated(func(f *TrafficFlow) { flow = f })
	ip := &layers.IPv4{SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	for i := 0; i < n; i++ {
		tcp := &layers.TCP{SrcPort: 12345, DstPort: 80, Seq: uint32(100 + i), ACK: true}
		tcp.Payload = []byte{byte(i)}
		p.Feed(nil, ip, tcp, time.Unix(int64(i+1), 0))
		if each != nil {
			each(flow.ClientConn)
		}
	}
	return flow.ClientConn
}

func TestStreamTimestampsReleaseConsumedOffsets(t *testing.T) {
	const segments = 10000
	peak, one := 0, make([]byte, 1)
	conn := feedTimestampSegments(t, segments, func(c *TrafficConnection) {
		_, err := c.Read(one)
		require.NoError(t, err)
		peak = max(peak, c.timestamps.n)
	})
	require.LessOrEqual(t, peak, 4096+2)
	// A buffered reader may still ask about any offset in its last 4096 bytes.
	for offset := segments - 4096; offset <= segments; offset++ {
		require.Equal(t, time.Unix(int64(offset), 0), conn.timestamps.at(offset))
	}
}

func TestStreamTimestampsBoundUnreadStream(t *testing.T) {
	const segments = 40000
	peak := 0
	conn := feedTimestampSegments(t, segments, func(c *TrafficConnection) {
		peak = max(peak, c.timestamps.n)
	})
	require.LessOrEqual(t, peak, 1<<14)
	require.Equal(t, time.Unix(segments, 0), conn.timestamps.at(segments))
	require.True(t, conn.timestamps.at(segments+1).IsZero())
	previous := time.Time{}
	for offset := 1; offset <= segments; offset++ {
		ts := conn.timestamps.at(offset)
		require.False(t, ts.Before(time.Unix(int64(offset), 0)), "a byte is never reported before its capture")
		require.False(t, ts.Before(previous))
		previous = ts
	}
	conn.Close()
	data, err := io.ReadAll(conn.GetBuffer())
	require.NoError(t, err)
	require.Len(t, data, segments)
}

func TestStreamTimestampsMergeEqualTimes(t *testing.T) {
	s := &streamTimestamps{}
	a, b := time.Unix(1, 0), time.Unix(2, 0)
	for _, ts := range []time.Time{a, a, a, b, b, a} {
		s.add(2, ts, 0)
	}
	require.Equal(t, 3, s.n)
	for offset, want := range map[int]time.Time{1: a, 6: a, 7: b, 10: b, 11: a, 12: a, 13: {}} {
		require.Equal(t, want, s.at(offset), "offset %d", offset)
	}
}

func TestQueuedHTTPResponseKeepsItsTimestamp(t *testing.T) {
	const segments = 10000
	one := make([]byte, 1)
	conn := feedTimestampSegments(t, segments, func(c *TrafficConnection) {
		_, err := c.Read(one)
		require.NoError(t, err)
		if c.stream.Count() != 5 {
			return
		}
		c.Flow.ClientConn.MarkAsHttpRequestConn(false)
		c.Flow.ServerConn.MarkAsHttpRequestConn(true)
		c.Flow.StashHTTPResponse(&http.Response{Header: http.Header{http.CanonicalHeaderKey(tsconst): {"5"}}})
	})
	req, err := http.NewRequest(http.MethodGet, "http://example.com/", bytes.NewReader(nil))
	require.NoError(t, err)
	conn.Flow.StashHTTPRequest(req)
	called := false
	conn.Flow.AutoTriggerHTTPFlow(func(_ *TrafficFlow, req *http.Request, rsp *http.Response) {
		called = true
		require.Equal(t, time.Unix(5, 0), req.Context().Value(responseTimeKey{}))
		require.Empty(t, rsp.Header)
	})
	require.True(t, called)
}

func TestStreamTimestampsThinAfterReordering(t *testing.T) {
	s := &streamTimestamps{}
	later := time.Unix(3, 0)
	s.add(1, later, 0)
	s.add(1, time.Unix(2, 0), 0)
	for i := 2; i <= maxStreamTimestamps; i++ {
		s.add(1, time.Unix(int64(i+2), 0), 0)
	}
	require.Equal(t, later, s.at(1))
	require.Equal(t, later, s.at(2))
	require.Equal(t, time.Unix(5, 0), s.at(3))
	require.Equal(t, time.Unix(maxStreamTimestamps+2, 0), s.at(maxStreamTimestamps+1))
}

func TestStreamTimestampsSteadyReaderDoesNotAllocate(t *testing.T) {
	s, size, second := &streamTimestamps{}, 0, int64(0)
	add := func() {
		second++
		s.add(1460, time.Unix(second, 0), size)
		size += 1460
	}
	for range 100 {
		add()
	}
	require.Zero(t, testing.AllocsPerRun(1000, add))
	require.LessOrEqual(t, len(s.ring), 8)
	require.Equal(t, time.Unix(second, 0), s.at(size))
}

func TestStreamTimestampsReleaseBurst(t *testing.T) {
	for _, tt := range []struct {
		name string
		last time.Time
	}{
		{"new capture time", time.Unix(maxStreamTimestamps+1, 0)},
		{"same capture time", time.Unix(maxStreamTimestamps, 0)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const size = 100
			s := &streamTimestamps{}
			for i := 1; i <= maxStreamTimestamps; i++ {
				s.add(size, time.Unix(int64(i), 0), 0)
			}
			require.Len(t, s.ring, maxStreamTimestamps)
			s.add(size, tt.last, size*maxStreamTimestamps)
			require.LessOrEqual(t, s.n, streamTimestampLookback/size+2)
			require.LessOrEqual(t, len(s.ring), streamTimestampsShrink)
			require.Equal(t, tt.last, s.at(size*(maxStreamTimestamps+1)))
			for offset := size*maxStreamTimestamps - streamTimestampLookback; offset <= size*maxStreamTimestamps; offset++ {
				require.Equal(t, time.Unix(int64((offset+size-1)/size), 0), s.at(offset), "offset %d", offset)
			}
		})
	}
}

func TestStreamTimestampsDroppedOffsetsHaveNoTime(t *testing.T) {
	s := &streamTimestamps{}
	for i := 1; i <= 10; i++ {
		s.add(1000, time.Unix(int64(i), 0), 0)
	}
	s.add(1000, time.Unix(11, 0), 10000) // the window starts at 5904
	for offset, want := range map[int]time.Time{1: {}, 5000: {}, 5001: time.Unix(6, 0), 11000: time.Unix(11, 0), 11001: {}} {
		require.Equal(t, want, s.at(offset), "offset %d", offset)
	}
	s.clear()
	s.add(1, time.Unix(12, 0), 0)
	require.Equal(t, time.Unix(12, 0), s.at(1))
}

func TestStreamTimestampsIgnoreWrappedReadCount(t *testing.T) {
	s := &streamTimestamps{}
	for i := 1; i <= 10; i++ {
		s.add(1000, time.Unix(int64(i), 0), math.MinInt)
	}
	s.add(0, time.Unix(11, 0), 0)
	require.Equal(t, 10, s.n)
	require.Equal(t, time.Unix(1, 0), s.at(1))
}
