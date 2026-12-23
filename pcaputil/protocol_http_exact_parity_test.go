package pcaputil_test

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"
)

func buildMinimalHTTPExchangePCAP(reqPayload, respPayload []byte) []byte {
	// Build a standard Ethernet + IPv4 + TCP 3-way handshake + request + response + FIN classic PCAP in memory.
	var out bytes.Buffer
	writeU16LE := func(v uint16) { out.Write([]byte{byte(v), byte(v >> 8)}) }
	writeU32LE := func(v uint32) { out.Write([]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)}) }
	writeU16BE := func(b []byte, off int, v uint16) { b[off], b[off+1] = byte(v>>8), byte(v) }
	writeU32BE := func(b []byte, off int, v uint32) {
		b[off], b[off+1], b[off+2], b[off+3] = byte(v>>24), byte(v>>16), byte(v>>8), byte(v)
	}

	// Global PCAP Header (microsecond LE, Ethernet=1)
	writeU32LE(0xa1b2c3d4)
	writeU16LE(2)
	writeU16LE(4)
	writeU32LE(0)
	writeU32LE(0)
	writeU32LE(65535)
	writeU32LE(1)

	sec := uint32(1700000000)
	usec := uint32(0)
	emitSeg := func(c2s bool, seq, ack uint32, flags byte, payload []byte) {
		usec += 1000
		ipLen := 20 + 20 + len(payload)
		frame := make([]byte, 14+ipLen)
		copy(frame[0:6], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
		copy(frame[6:12], []byte{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb})
		writeU16BE(frame, 12, 0x0800)
		ip := frame[14:]
		ip[0], ip[8], ip[9] = 0x45, 64, 6
		writeU16BE(ip, 2, uint16(ipLen))
		srcIP, dstIP := []byte{10, 0, 0, 1}, []byte{10, 0, 0, 2}
		srcPort, dstPort := uint16(51234), uint16(80)
		if !c2s {
			srcIP, dstIP = dstIP, srcIP
			srcPort, dstPort = dstPort, srcPort
		}
		copy(ip[12:16], srcIP)
		copy(ip[16:20], dstIP)
		tcp := ip[20:]
		writeU16BE(tcp, 0, srcPort)
		writeU16BE(tcp, 2, dstPort)
		writeU32BE(tcp, 4, seq)
		writeU32BE(tcp, 8, ack)
		tcp[12], tcp[13] = 0x50, flags
		writeU16BE(tcp, 14, 64240)
		copy(tcp[20:], payload)

		writeU32LE(sec)
		writeU32LE(usec)
		writeU32LE(uint32(len(frame)))
		writeU32LE(uint32(len(frame)))
		out.Write(frame)
	}

	const (
		flagFIN = 0x01
		flagSYN = 0x02
		flagPSH = 0x08
		flagACK = 0x10
	)
	cSeq, sSeq := uint32(1000), uint32(2000)
	emitSeg(true, cSeq, 0, flagSYN, nil)
	cSeq++
	emitSeg(false, sSeq, cSeq, flagSYN|flagACK, nil)
	sSeq++
	emitSeg(true, cSeq, sSeq, flagACK, nil)
	if len(reqPayload) > 0 {
		emitSeg(true, cSeq, sSeq, flagPSH|flagACK, reqPayload)
		cSeq += uint32(len(reqPayload))
		emitSeg(false, sSeq, cSeq, flagACK, nil)
	}
	if len(respPayload) > 0 {
		emitSeg(false, sSeq, cSeq, flagPSH|flagACK, respPayload)
		sSeq += uint32(len(respPayload))
		emitSeg(true, cSeq, sSeq, flagACK, nil)
	}
	emitSeg(true, cSeq, sSeq, flagFIN|flagACK, nil)
	cSeq++
	emitSeg(false, sSeq, cSeq, flagFIN|flagACK, nil)
	sSeq++
	emitSeg(true, cSeq, sSeq, flagACK, nil)
	return out.Bytes()
}

func TestHTTPExactEagerDeferredScanParity(t *testing.T) {
	cases := []struct {
		name          string
		req           string
		resp          string
		wantDecoded   uint64
		wantMalformed uint64
	}{
		{
			name:        "status_line_without_trailing_space_yahoo_ats",
			req:         "GET /pixel HTTP/1.1\r\nHost: ads.example.com\r\n\r\n",
			resp:        "HTTP/1.1 200\r\nDate: Thu, 23 Dec 2026 00:00:00 GMT\r\nContent-Length: 2\r\n\r\nOK",
			wantDecoded: 2,
		},
		{
			name:        "single_byte_lf_header_terminator_goahead_webs",
			req:         "GET / HTTP/1.1\r\nHost: 192.168.88.115\r\n\r\n",
			resp:        "HTTP/1.1 200 OK\r\nServer: GoAhead-Webs\r\nSet-Cookie: sessionId=abc; path=/\nContent-Type: text/html\r\nContent-Length: 4\r\n\r\n<h1>",
			wantDecoded: 2,
		},
		{
			name:        "padded_chunk_size_valid_trailers",
			req:         "GET /stream HTTP/1.1\r\nHost: example.com\r\n\r\n",
			resp:        "HTTP/1.1 200\r\nTransfer-Encoding: chunked\r\n\r\n 3 ;ext=1\r\nabc\r\n0\r\nX-Check: ok\r\n\r\n",
			wantDecoded: 2,
		},
		{
			name:          "empty_header_name_colon_space_rejected_uniformly",
			req:           "GET /ad HTTP/1.1\r\nHost: lijit.example.com\r\n\r\n",
			resp:          "HTTP/1.1 200 OK\r\n: \r\nContent-Length: 0\r\n\r\n",
			wantDecoded:   1,
			wantMalformed: 1,
		},
		{
			name:          "forbidden_framing_header_in_chunk_trailers_rejected_uniformly",
			req:           "GET /chunk HTTP/1.1\r\nHost: example.com\r\n\r\n",
			resp:          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\nContent-Length: 1\r\n\r\n",
			wantDecoded:   1,
			wantMalformed: 1,
		},
	}

	for _, tc := range cases {
		for _, workers := range []int{1, 4} {
			t.Run(fmt.Sprintf("%s/w=%d", tc.name, workers), func(t *testing.T) {
				raw := buildMinimalHTTPExchangePCAP([]byte(tc.req), []byte(tc.resp))
				ctx := context.Background()
				optW := pcaputil.WithTCPReassemblyWorkers(workers)

				var eager []*shark.Event
				stEager, err := shark.Analyze(ctx, bytes.NewReader(raw), func(e *shark.Event) error {
					eager = append(eager, e)
					return nil
				}, optW)
				require.NoError(t, err)
				require.Equal(t, tc.wantDecoded, stEager.Decoded)
				require.Equal(t, tc.wantMalformed, stEager.Malformed)

				scratch := bytes.Clone(raw)
				var deferred []*shark.Event
				stDef, err := shark.Analyze(ctx, bytes.NewReader(scratch), func(e *shark.Event) error {
					deferred = append(deferred, e)
					return nil
				}, optW, pcaputil.WithProtocolDeferred(true))
				clear(scratch)
				require.NoError(t, err)
				require.Equal(t, tc.wantDecoded, stDef.Deferred)
				require.Equal(t, tc.wantMalformed, stDef.Malformed)
				require.Len(t, deferred, len(eager))

				if workers == 1 {
					for i := range eager {
						eg, df := eager[i], deferred[i]
						if eg.Status == "decoded" {
							require.Equal(t, "deferred", df.Status)
							ef, err := eg.GetFields()
							require.NoError(t, err)
							dfOwned, err := df.GetFields()
							require.NoError(t, err)
							require.Equal(t, ef, dfOwned)
							require.NoError(t, df.VisitFields(func(borrowed map[string]any) error {
								require.Equal(t, dfOwned, borrowed)
								return nil
							}))
						} else {
							require.Equal(t, eg.Status, df.Status)
						}
					}

					idx := 0
					stScan, err := shark.Scan(ctx, bytes.NewReader(raw), func(v shark.View) error {
						df := deferred[idx]
						require.Equal(t, df.Status, v.Status())
						fields, fErr := v.Fields()
						if df.Status == "deferred" {
							require.NoError(t, fErr)
							want, _ := df.GetFields()
							require.Equal(t, want, fields)
						} else {
							require.Error(t, fErr)
						}
						idx++
						return nil
					}, optW)
					require.NoError(t, err)
					require.Equal(t, stDef, stScan)
				}
			})
		}
	}
}
