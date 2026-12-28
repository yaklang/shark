package pcaputil

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHTTP2FragmentsRequireCompleteFrames(t *testing.T) {
	padded := h2TestFrame(0, 8, 3, append([]byte{16}, make([]byte, 29)...))
	reset := h2TestFrame(3, 0, 3, []byte{0, 0, 0, 8})
	for _, tt := range []struct {
		name, status string
		wire         []byte
		limit        int
	}{
		{"truncated padded", "incomplete", padded[:13], 16 << 20},
		{"truncated plain", "incomplete", h2TestFrame(0, 0, 3, []byte("complete"))[:13], 16 << 20},
		{"limited padded", "limited", h2TestFrame(0, 8, 3, append([]byte{96}, make([]byte, 199)...)), 64},
		{"limited plain", "limited", h2TestFrame(0, 0, 3, make([]byte, 200)), 64},
		{"truncated reset", "incomplete", reset[:11], 16 << 20},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var events []*ProtocolEvent
			c := NewDefaultConfig()
			require.NoError(t, WithBinParserConfig(BinParserConfig{MaxMessageBytes: tt.limit, OnEvent: func(e *ProtocolEvent) { events = append(events, e) }})(c))
			require.NoError(t, c.prepareBinParser())
			f := &binFlow{a: c.binParser, id: 1, ports: [2]uint16{12345, 8080}}
			valid := []string{":method", "POST", ":scheme", "http", ":path", "/"}
			f.feed(0, append([]byte(binH2Preface), h2TestFrame(4, 0, 0, nil)...), time.Unix(1, 0))
			f.feed(1, h2TestFrame(4, 0, 0, nil), time.Unix(1, 0))
			f.feed(0, h2TestFrame(1, 4, 3, h2TestHeaders(t, valid...)), time.Unix(1, 0))
			f.feed(0, tt.wire, time.Unix(1, 0))
			f.close(TrafficFlowCloseReason_FIN)
			require.NotEmpty(t, events)
			e := events[len(events)-1]
			require.Equal(t, "http2", e.Protocol)
			require.Equal(t, tt.status, e.Status)
			require.Equal(t, tt.wire[3], e.Raw[3])
			_, ok := e.HTTP2DataFragment()
			require.False(t, ok)
			_, ok = e.HTTP2StreamReset()
			require.False(t, ok)
		})
	}

	fragment, ok := (&ProtocolEvent{Protocol: "http2", Status: "decoded", Raw: padded}).HTTP2DataFragment()
	require.True(t, ok)
	require.Equal(t, uint64(3), fragment.StreamID)
	require.Len(t, fragment.Payload, 13)
	fragment, ok = (&ProtocolEvent{Protocol: "http2", Status: "decoded", Raw: h2TestFrame(0, 1, 3, nil)}).HTTP2DataFragment()
	require.True(t, ok)
	require.True(t, fragment.EndStream)
	require.Equal(t, []byte{}, fragment.Payload)
	for _, payload := range [][]byte{nil, {1}} {
		_, ok = (&ProtocolEvent{Protocol: "http2", Status: "deferred", Raw: h2TestFrame(0, 8, 3, payload)}).HTTP2DataFragment()
		require.False(t, ok)
	}
	stream, ok := (&ProtocolEvent{Protocol: "http2", Status: "decoded", Raw: reset}).HTTP2StreamReset()
	require.True(t, ok)
	require.Equal(t, uint64(3), stream)
}
