package sharkcli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/pcaputil"
)

func TestObjectExportRetiresBodylessHTTPAndEvictsOverflowFIFO(t *testing.T) {
	t.Run("Bodyless304RetiresRequestContextViaEndToEndExport", func(t *testing.T) {
		// Pack >4100 GET/304 exchanges followed by one 200 OK with body onto one TCP flow.
		const count = 4105
		var reqChunks, respChunks []string
		var reqBuf, respBuf strings.Builder
		for i := 0; i < count; i++ {
			fmt.Fprintf(&reqBuf, "GET /item/%d HTTP/1.1\r\nHost: example.test\r\n\r\n", i)
			respBuf.WriteString("HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n")
			if (i+1)%64 == 0 || i == count-1 {
				reqChunks = append(reqChunks, reqBuf.String())
				respChunks = append(respChunks, respBuf.String())
				reqBuf.Reset()
				respBuf.Reset()
			}
		}
		reqChunks = append(reqChunks, "GET /final/payload.txt HTTP/1.1\r\nHost: example.test\r\n\r\n")
		respChunks = append(respChunks, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nfinal-bytes")

		input := analysisHTTPFixture(t, reqChunks, respChunks)
		dir := filepath.Join(t.TempDir(), "objects-304")
		var output bytes.Buffer
		require.NoError(t, invoke(&output, "-r", input, "--json", "--export-objects", dir))

		var manifests []map[string]any
		for _, row := range analysisJSONRows(t, output.Bytes()) {
			if row["record_type"] == "object_export" {
				manifests = append(manifests, row)
			}
		}
		require.Len(t, manifests, 1)
		require.Equal(t, "/final/payload.txt", manifests[0]["uri"])
		require.Equal(t, "GET", manifests[0]["method"])
		body, err := os.ReadFile(manifests[0]["path"].(string))
		require.NoError(t, err)
		require.Equal(t, "final-bytes", string(body))
	})

	t.Run("UnmatchedHTTPRequestsAndStreamsEvictFIFO", func(t *testing.T) {
		exporter, err := newObjectExporter(filepath.Join(t.TempDir(), "fifo"))
		require.NoError(t, err)

		// Exceed 4096 unmatched requests without responses; FIFO eviction must keep state bounded.
		const totalReqs = 4200
		for i := uint64(1); i <= totalReqs; i++ {
			obs := &objectObservation{
				id:       i,
				protocol: "http",
				request:  true,
				method:   "GET",
				uri:      fmt.Sprintf("/scan/%d", i),
			}
			require.NoError(t, exporter.observe([]*objectObservation{obs}))
		}
		require.LessOrEqual(t, len(exporter.requests), 4096)
		require.Nil(t, exporter.requests[1], "oldest unmatched request should be evicted FIFO")
		require.NotNil(t, exporter.requests[totalReqs], "newest request should remain cached")

		// Export a 200 OK response matching the newest request.
		resp := &objectObservation{
			id:          totalReqs + 1,
			responseTo:  totalReqs,
			protocol:    "http",
			objectType:  "http_body",
			status:      200,
			contentType: "text/plain",
			body:        bytes.NewReader([]byte("survived")),
		}
		manifest, err := exporter.process(resp, true)
		require.NoError(t, err)
		require.NotNil(t, manifest)
		require.Equal(t, fmt.Sprintf("/scan/%d", totalReqs), manifest.URI)
		exporter.forget(resp)
		require.Nil(t, exporter.requests[totalReqs])

		// Exceed 4096 unclosed HTTP/2 streams; FIFO eviction must release body bytes and keep map bounded.
		const totalStreams = 4150
		for sid := uint64(1); sid <= totalStreams; sid++ {
			key := httpStreamKey{protocol: "h2", flowID: 1, streamID: sid}
			hdr := &objectObservation{
				id:         sid*2 - 1,
				protocol:   "http2",
				request:    false,
				status:     200,
				httpStream: &httpStreamFragment{key: key, direction: 1, headerKind: "response"},
			}
			_, err := exporter.process(hdr, true)
			require.NoError(t, err)
			data := &objectObservation{
				id:         sid * 2,
				protocol:   "http2",
				httpStream: &httpStreamFragment{key: key, direction: 1, payload: []byte("abcd")},
			}
			_, err = exporter.process(data, true)
			require.NoError(t, err)
		}
		require.LessOrEqual(t, len(exporter.httpStream), 4096)
		require.Equal(t, len(exporter.httpStream)*4, exporter.httpStreamBytes)
		require.Nil(t, exporter.httpStream[httpStreamKey{protocol: "h2", flowID: 1, streamID: 1}])
	})

	t.Run("FTP226NotHijackedByHTTP1Observer", func(t *testing.T) {
		ftpEvent := &pcaputil.ProtocolEvent{
			ID:           99,
			ResponseTo:   98,
			Protocol:     "ftp",
			Status:       "decoded",
			Completeness: "transaction",
			Session: map[string]any{
				"Code":        226,
				"Transfer ID": uint64(7),
			},
		}
		require.Nil(t, observedHTTP1Object(ftpEvent))

		// Bodyless HTTP responses (304/101/malformed) emit lightweight retirement observations,
		// whereas interim 100 Continue responses preserve the cached request context.
		malformedResp := &pcaputil.ProtocolEvent{
			ID:         201,
			ResponseTo: 200,
			Protocol:   "http",
			Status:     "malformed",
		}
		obs := observedHTTP1Object(malformedResp)
		require.NotNil(t, obs)
		require.Nil(t, obs.body)
		require.Equal(t, uint64(200), obs.responseTo)

		continueResp := &pcaputil.ProtocolEvent{
			ID:           202,
			ResponseTo:   200,
			Protocol:     "http",
			Status:       "decoded",
			Completeness: "transaction",
			Raw:          []byte("HTTP/1.1 100 Continue\r\n\r\n"),
		}
		require.Nil(t, observedHTTP1Object(continueResp))

		switchingResp := &pcaputil.ProtocolEvent{
			ID:           203,
			ResponseTo:   200,
			Protocol:     "http",
			Status:       "decoded",
			Completeness: "transaction",
			Raw:          []byte("HTTP/1.1 101 Switching Protocols\r\n\r\n"),
		}
		obs101 := observedHTTP1Object(switchingResp)
		require.NotNil(t, obs101)
		require.Nil(t, obs101.body)
		require.Equal(t, uint64(200), obs101.responseTo)
	})
}
