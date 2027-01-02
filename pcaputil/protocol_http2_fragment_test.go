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

func TestHTTP2FragmentsRequireAdmittedFrames(t *testing.T) {
	request := h2TestFrame(1, 5, 1, h2TestHeaders(t, ":method", "POST", ":scheme", "http", ":path", "/"))
	response := func(id uint32, fields ...string) []byte {
		return h2TestFrame(1, 4, id, h2TestHeaders(t, append([]string{":status", "200"}, fields...)...))
	}
	push := h2TestFrame(5, 4, 1, append([]byte{0, 0, 0, 2}, h2TestHeaders(t, ":method", "GET", ":scheme", "http", ":path", "/", ":authority", "x")...))
	reset := []byte{0, 0, 0, 8}
	for _, tt := range []struct {
		name, status string
		wire         [][]byte // server frames; the first DATA or RST_STREAM has status
		exhaust      bool     // no state budget is left for the last frame
		body         string
		resets       []uint64
	}{
		{name: "reset length", status: "malformed", wire: [][]byte{h2TestFrame(3, 0, 1, nil)}},
		{name: "reset stream zero", status: "malformed", wire: [][]byte{h2TestFrame(3, 0, 0, reset)}},
		{name: "reset unobserved stream", status: "context-required", wire: [][]byte{h2TestFrame(3, 0, 5, reset)}},
		{name: "data stream zero", status: "malformed", wire: [][]byte{h2TestFrame(0, 0, 0, []byte("data"))}},
		{name: "data unobserved stream", status: "context-required", wire: [][]byte{h2TestFrame(0, 0, 5, []byte("data"))}},
		{name: "data before validation", status: "context-required", wire: [][]byte{h2TestFrame(0, 0, 0, []byte("data"))}, exhaust: true},
		{name: "reset before validation", status: "context-required", wire: [][]byte{h2TestFrame(3, 0, 1, reset)}, exhaust: true},
		// The frames below are valid HTTP/2; only their content is not interpreted.
		{name: "grpc encoding", status: "context-required", body: "\x01\x00\x00\x00\x03one\x01\x00\x00\x00\x03two", wire: [][]byte{
			response(1, "content-type", "application/grpc", "grpc-encoding", "snappy"),
			h2TestFrame(0, 0, 1, []byte("\x01\x00\x00\x00\x03one")), h2TestFrame(0, 1, 1, []byte("\x01\x00\x00\x00\x03two")),
		}},
		{name: "grpc message limit", status: "limited", body: "\x00\xff\xff\xff\xffrest", wire: [][]byte{
			response(1, "content-type", "application/grpc"),
			h2TestFrame(0, 0, 1, []byte("\x00\xff\xff\xff\xff")), h2TestFrame(0, 1, 1, []byte("rest")),
		}},
		{name: "pushed stream", status: "context-required", body: "pushed", resets: []uint64{2}, wire: [][]byte{
			push, response(2), h2TestFrame(0, 0, 2, []byte("pushed")), h2TestFrame(3, 0, 2, reset),
		}},
	} {
		for _, deferred := range []bool{false, true} {
			t.Run(tt.name+map[bool]string{true: " deferred"}[deferred], func(t *testing.T) {
				var body []byte
				var resets []uint64
				var statuses []string
				c := NewDefaultConfig()
				require.NoError(t, WithBinParserConfig(BinParserConfig{Deferred: deferred, OnEvent: func(e *ProtocolEvent) {
					if completeHTTP2Frame(e.Raw) && (e.Raw[3] == 0 || e.Raw[3] == 3) {
						statuses = append(statuses, e.Status)
					}
					if data, ok := e.HTTP2DataFragment(); ok {
						body = append(body, data.Payload...)
					}
					if id, ok := e.HTTP2StreamReset(); ok {
						resets = append(resets, id)
					}
				}})(c))
				require.NoError(t, c.prepareBinParser())
				f := &binFlow{a: c.binParser, id: 1, ports: [2]uint16{12345, 8080}}
				ts := time.Unix(1, 0)
				f.feed(0, append([]byte(binH2Preface), h2TestFrame(4, 0, 0, nil)...), ts)
				f.feed(1, h2TestFrame(4, 0, 0, nil), ts)
				f.feed(0, request, ts)
				for i, wire := range tt.wire {
					if tt.exhaust && i == len(tt.wire)-1 {
						f.sessionBytes = 0
						f.a.config.MaxBufferedBytes = int(f.a.buffered.Load()) + len(wire)
					}
					f.feed(1, wire, ts)
				}
				require.NotEmpty(t, statuses)
				require.Equal(t, tt.status, statuses[0])
				require.Equal(t, tt.body, string(body))
				require.Equal(t, tt.resets, resets)
			})
		}
	}
}
