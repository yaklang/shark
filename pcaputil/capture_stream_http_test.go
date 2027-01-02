package pcaputil

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPacketAnalyzerRejectsStreamWithFullStreamParsers(t *testing.T) {
	cases := []struct {
		name string
		opt  CaptureOption
	}{
		{"http-flow", WithHTTPFlow(func(*TrafficFlow, *http.Request, *http.Response) {})},
		{"http-request", WithHTTPRequest(func(*TrafficFlow, *http.Request) {})},
		{"full-stream-pool", withFullStreamPool(func(*TrafficPool) {})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, err := NewPacketAnalyzer(WithTCPReassemblyStream(64), tc.opt)
			require.ErrorContains(t, err, "TCP streaming cannot be combined with built-in HTTP/TLS parsers")
			require.Nil(t, a)
		})
	}
}

func TestHTTPFlowCallbackPanicRecoveredSingleWorker(t *testing.T) {
	req := "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"
	resp := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

	orders := []struct {
		name  string
		steps []tcpStep
	}{
		{
			name: "request-then-response",
			steps: []tcpStep{
				{seq: 0, syn: true},
				{seq: 0, syn: true, reverse: true},
				{seq: 1, data: req},
				{seq: 1, data: resp, reverse: true},
				{seq: 1 + uint32(len(req)), fin: true},
				{seq: 1 + uint32(len(resp)), fin: true, reverse: true},
			},
		},
		{
			name: "response-then-request",
			steps: []tcpStep{
				{seq: 0, syn: true},
				{seq: 0, syn: true, reverse: true},
				{seq: 1, data: resp, reverse: true},
				{seq: 1, data: req},
				{seq: 1 + uint32(len(req)), fin: true},
				{seq: 1 + uint32(len(resp)), fin: true, reverse: true},
			},
		},
	}

	for _, workers := range []int{1, 2} {
		for _, tc := range orders {
			name := tc.name + "/workers-1"
			if workers == 2 {
				name = tc.name + "/workers-2"
			}
			t.Run(name, func(t *testing.T) {
				wire := binTestPcap(t, tc.steps, 80, false, false)
				var stats TCPReassemblyStats
				err := ReplayPcap(
					bytes.NewReader(wire),
					WithTCPReassemblyWorkers(workers),
					WithTCPReassemblyStats(func(s TCPReassemblyStats) { stats = s }),
					WithHTTPFlow(func(*TrafficFlow, *http.Request, *http.Response) {
						panic("http flow callback failed")
					}),
				)
				require.ErrorContains(t, err, "http flow callback failed")
				require.GreaterOrEqual(t, stats.CallbackPanics, uint64(1))
			})
		}
	}
}
