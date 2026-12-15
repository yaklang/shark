package pcaputil

import (
	"bytes"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRecordedInspectorReplay(t *testing.T) {
	wire := string(binMQTTConnect) + string(binMQTTPublish(32))
	capture := binTestPcap(t, []tcpStep{{seq: 0, syn: true}, {seq: 1, data: wire}}, 1883, false, false)
	for _, workers := range []int{1, 2, 4} {
		view, err := NewBinParserInspector(32, 65536)
		require.NoError(t, err)
		var recording bytes.Buffer
		err = ReplayPcap(bytes.NewReader(capture), WithTCPReassemblyWorkers(workers), WithBinParser(view.OnEvent), WithBinParserDeferred(true), WithCaptureWriter(&recording))
		require.NoError(t, err)
		rows := view.Rows("mqtt", 0)
		require.Len(t, rows, 2)
		detail, err := view.Details(rows[1].ID)
		require.NoError(t, err)
		require.Equal(t, "decoded", detail.Status)
		events, _, err := binReplay(t, recording.Bytes(), workers)
		require.NoError(t, err)
		require.Len(t, events, 2)
	}
}

func TestProtocolSubscriptionFixtures(t *testing.T) {
	for name, want := range map[string]int{"http2-multiplex": 12, "mysql-classic": 14} {
		t.Run(name, func(t *testing.T) {
			var events []*ProtocolEvent
			err := ReplayPcapFile(fixturePath(t, filepath.Join("testdata", "protocol-sessions", name+".pcap")), WithOnProtocolMessage(func(e *ProtocolEvent) { events = append(events, e) }))
			require.NoError(t, err)
			require.Len(t, events, want)
			for _, e := range events {
				require.Equal(t, "decoded", e.Status)
				require.NotEmpty(t, e.Session)
				require.NotEmpty(t, e.Fields)
			}
		})
	}
}

// Preserve the HTTP pairing and capture-clock checks from issue 1043.
func TestHTTPPairing1043(t *testing.T) {
	for name, want := range map[string]int32{"image.pcapng": 5, "aes_wtih_magic.pcapng": 2} {
		t.Run(name, func(t *testing.T) {
			var pairs atomic.Int32
			var future atomic.Bool
			cutoff := time.Now().Add(time.Minute)
			err := OpenPcapFile(fixturePath(t, filepath.Join("tests", name)), WithHTTPFlow(func(_ *TrafficFlow, req *http.Request, resp *http.Response) {
				if req == nil || resp == nil {
					return
				}
				if name == "image.pcapng" && (!strings.Contains(strings.ToLower(req.URL.Path), "shell.jsp") || resp.StatusCode != http.StatusOK) {
					return
				}
				start, end := HTTPFlowTimes(req)
				if start.After(cutoff) || end.After(cutoff) {
					future.Store(true)
				}
				pairs.Add(1)
			}))
			require.NoError(t, err)
			require.False(t, future.Load())
			require.Equal(t, want, pairs.Load())
		})
	}
}
