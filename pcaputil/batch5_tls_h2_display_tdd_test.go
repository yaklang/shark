package pcaputil

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func buildTLS12ALPNHello(client bool, random [32]byte, suite uint16, alpn string) []byte {
	var ext bytes.Buffer
	if alpn != "" {
		proto := []byte(alpn)
		listLen := 1 + len(proto)
		extLen := 2 + listLen
		binary.Write(&ext, binary.BigEndian, uint16(16)) // ALPN extension
		binary.Write(&ext, binary.BigEndian, uint16(extLen))
		binary.Write(&ext, binary.BigEndian, uint16(listLen))
		ext.WriteByte(byte(len(proto)))
		ext.Write(proto)
	}
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // TLS 1.2
	body.Write(random[:])
	body.WriteByte(0) // session_id len = 0
	if client {
		binary.Write(&body, binary.BigEndian, uint16(2))
		binary.Write(&body, binary.BigEndian, suite)
		body.Write([]byte{1, 0}) // compression methods: null
	} else {
		binary.Write(&body, binary.BigEndian, suite)
		body.WriteByte(0) // compression method: null
	}
	binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())

	hsType := byte(2)
	if client {
		hsType = 1
	}
	hs := make([]byte, 4+body.Len())
	hs[0] = hsType
	hs[1] = byte(body.Len() >> 16)
	hs[2] = byte(body.Len() >> 8)
	hs[3] = byte(body.Len())
	copy(hs[4:], body.Bytes())

	rec := make([]byte, 5+len(hs))
	rec[0], rec[1], rec[2] = 22, 3, 3
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func buildH2RawFrame(typ, flags byte, stream uint32, payload []byte) []byte {
	out := make([]byte, 9+len(payload))
	out[0] = byte(len(payload) >> 16)
	out[1] = byte(len(payload) >> 8)
	out[2] = byte(len(payload))
	out[3] = typ
	out[4] = flags
	binary.BigEndian.PutUint32(out[5:9], stream&0x7fffffff)
	copy(out[9:], payload)
	return out
}

func TestTLS12ALPNH2ServerFirstSettingsAndWindowUpdateDecodesAndExports(t *testing.T) {
	var clientRand, serverRand [32]byte
	master := make([]byte, 48)
	for i := range clientRand {
		clientRand[i] = byte(0x10 + i)
		serverRand[i] = byte(0x40 + i)
	}
	for i := range master {
		master[i] = byte(0x80 + i)
	}
	const suite = uint16(0xc02f) // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	provider, err := ParseTLSKeyLog(fmt.Sprintf("CLIENT_RANDOM %x %x \\\n", clientRand, master))
	require.NoError(t, err)

	sealer := newBinTLS()
	sealer.client, sealer.version, sealer.suite = 0, 0x303, suite
	sealer.random, sealer.serverRandom = clientRand[:], serverRand[:]
	ok, err := sealer.loadKey(0, provider)
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = sealer.loadKey(1, provider)
	require.NoError(t, err)
	require.True(t, ok)

	var sealSeq [2]uint64
	sealTLS12 := func(dir int, contentType byte, plain []byte) []byte {
		seq := sealSeq[dir]
		sealSeq[dir]++
		explicitNonce := make([]byte, 8)
		binary.BigEndian.PutUint64(explicitNonce, seq)
		nonce := make([]byte, 12)
		copy(nonce[:4], sealer.iv[dir])
		copy(nonce[4:], explicitNonce)
		aad := make([]byte, 13)
		binary.BigEndian.PutUint64(aad[:8], seq)
		aad[8], aad[9], aad[10] = contentType, 3, 3
		binary.BigEndian.PutUint16(aad[11:13], uint16(len(plain)))
		ciphertext := sealer.keys[dir].Seal(nil, nonce, plain, aad)
		rec := make([]byte, 5+8+len(ciphertext))
		rec[0], rec[1], rec[2] = contentType, 3, 3
		binary.BigEndian.PutUint16(rec[3:5], uint16(8+len(ciphertext)))
		copy(rec[5:13], explicitNonce)
		copy(rec[13:], ciphertext)
		return rec
	}

	finishedHS := append([]byte{20, 0, 0, 12}, bytes.Repeat([]byte{0xaa}, 12)...)
	ccsRec := []byte{20, 3, 3, 0, 1, 1}

	// Server preface sent FIRST in TLS 1.2: 18-byte SETTINGS (3 params) + 4-byte stream-0 WINDOW_UPDATE = 40 bytes.
	srvSettingsPayload := make([]byte, 18)
	binary.BigEndian.PutUint16(srvSettingsPayload[0:2], 3) // MAX_CONCURRENT_STREAMS
	binary.BigEndian.PutUint32(srvSettingsPayload[2:6], 128)
	binary.BigEndian.PutUint16(srvSettingsPayload[6:8], 4) // INITIAL_WINDOW_SIZE
	binary.BigEndian.PutUint32(srvSettingsPayload[8:12], 65535)
	binary.BigEndian.PutUint16(srvSettingsPayload[12:14], 5) // MAX_FRAME_SIZE
	binary.BigEndian.PutUint32(srvSettingsPayload[14:18], 16384)
	winUpdatePayload := []byte{0x00, 0x7f, 0xff, 0x00}
	serverFirstH2 := append(buildH2RawFrame(4, 0, 0, srvSettingsPayload), buildH2RawFrame(8, 0, 0, winUpdatePayload)...)
	require.Len(t, serverFirstH2, 40)

	// Verify probeKafka alone treats coalesced server SETTINGS + WINDOW_UPDATE as ambiguous-settings (NeedMore), never Produce.
	probeRes := probeKafka(serverFirstH2, 1<<20)
	require.Equal(t, ProbeNeedMore, probeRes.Verdict, "coalesced H2 server SETTINGS + WINDOW_UPDATE must not commit Kafka Produce")
	probeResBounded := probeKafka(serverFirstH2, 4096)
	require.Equal(t, ProbeNeedMore, probeResBounded.Verdict, "bounded-window probeKafka must keep coalesced H2 server preface as ambiguous-settings")
	require.Equal(t, "ambiguous-settings", probeResBounded.Version)

	// Request on stream 1: :method GET (0x82), :scheme https (0x87), :path / (0x84), :authority example.test (0x41)
	reqHpack := []byte{0x82, 0x87, 0x84, 0x41, byte(len("example.test"))}
	reqHpack = append(reqHpack, "example.test"...)
	clientH2 := append([]byte(binH2Preface), buildH2RawFrame(4, 0, 0, nil)...)
	clientH2 = append(clientH2, buildH2RawFrame(4, 1, 0, nil)...)         // SETTINGS ACK
	clientH2 = append(clientH2, buildH2RawFrame(1, 0x05, 1, reqHpack)...) // END_HEADERS | END_STREAM

	// Response on stream 1: :status 200 (0x88), content-type (static index 31 -> 0x5f): text/plain
	respBody := []byte("mozilla-tls12-h2-ok")
	respHpack := []byte{0x88, 0x5f, byte(len("text/plain"))}
	respHpack = append(respHpack, "text/plain"...)
	serverRespH2 := append(buildH2RawFrame(4, 1, 0, nil), buildH2RawFrame(1, 0x04, 1, respHpack)...)
	serverRespH2 = append(serverRespH2, buildH2RawFrame(0, 0x01, 1, respBody)...)

	clientFlight1 := buildTLS12ALPNHello(true, clientRand, suite, "h2")
	serverFlight1 := buildTLS12ALPNHello(false, serverRand, suite, "h2")
	clientFlight2 := append(bytes.Clone(ccsRec), sealTLS12(0, 22, finishedHS)...)
	serverFlight2 := append(bytes.Clone(ccsRec), sealTLS12(1, 22, finishedHS)...)
	serverApp1 := sealTLS12(1, 23, serverFirstH2)
	clientApp1 := sealTLS12(0, 23, clientH2)
	serverApp2 := sealTLS12(1, 23, serverRespH2)

	cSeq, sSeq := uint32(1), uint32(1)
	var steps []tcpStep
	steps = append(steps, tcpStep{seq: 0, syn: true}, tcpStep{seq: 0, syn: true, reverse: true})
	addSeg := func(rev bool, payload []byte) {
		if !rev {
			steps = append(steps, tcpStep{seq: cSeq, data: string(payload)})
			cSeq += uint32(len(payload))
		} else {
			steps = append(steps, tcpStep{seq: sSeq, data: string(payload), reverse: true})
			sSeq += uint32(len(payload))
		}
	}
	addSeg(false, clientFlight1)
	addSeg(true, serverFlight1)
	addSeg(false, clientFlight2)
	addSeg(true, serverFlight2)
	addSeg(true, serverApp1)  // Server sends SETTINGS + WINDOW_UPDATE BEFORE client preface!
	addSeg(false, clientApp1) // Client sends PRI * HTTP/2.0 + SETTINGS + GET /
	addSeg(true, serverApp2)  // Server sends 200 OK HEADERS + DATA

	pcapBytes := binTestPcap(t, steps, 443, true, false)
	for _, deferred := range []bool{false, true} {
		for _, workers := range []int{1, 4} {
			events, _, err := binReplay(t, pcapBytes, workers, WithTLSSecrets(provider), WithProtocolDeferred(deferred))
			require.NoError(t, err)
			h2Count := 0
			var gotBody []byte
			for _, e := range events {
				require.NotEqual(t, "kafka", e.Protocol, "TLS 1.2 ALPN=h2 server preface must never classify as kafka")
				if e.Protocol == "http2" {
					if deferred {
						require.Contains(t, []string{"decoded", "deferred"}, e.Status)
					} else {
						require.Equal(t, "decoded", e.Status, e.Error)
					}
					h2Count++
					if frag, ok := e.HTTP2DataFragment(); ok && e.Direction == 1 {
						gotBody = append(gotBody, frag.Payload...)
					}
				}
			}
			require.Equal(t, 8, h2Count)
			require.Equal(t, respBody, gotBody)
		}
	}

	// Negative contract check: a stream-level server HEADERS frame before client SETTINGS is still rejected.
	h2Only := newBinHTTP2(0)
	_, err = h2Only.consume(1, buildH2RawFrame(4, 0, 0, nil))
	require.NoError(t, err)
	_, err = h2Only.consume(1, buildH2RawFrame(1, 0x04, 1, respHpack))
	require.ErrorContains(t, err, "HTTP/2 missing client SETTINGS")
}

func TestHTTPDisplayDirectionBudgetAnd64BitContentLength(t *testing.T) {
	desc, ok := LookupDisplayField("http.request.header.length")
	require.True(t, ok)
	require.Equal(t, 64, desc.Bits)

	// Build an HTTP/2 & HTTP/3 response with 13 headers (>= 8, previously exhausting remaining=8) and content-length: 100000 (> 65535).
	respHeaders := []map[string]any{{"Name": ":status", "Value": "200"}}
	for i := 0; i < 10; i++ {
		respHeaders = append(respHeaders, map[string]any{"Name": fmt.Sprintf("x-extra-%d", i), "Value": "v"})
	}
	respHeaders = append(respHeaders,
		map[string]any{"Name": "content-type", "Value": "application/octet-stream"},
		map[string]any{"Name": "content-length", "Value": "100000"},
	)

	for _, proto := range []string{"http2", "http3"} {
		respEvent := &ProtocolEvent{
			Protocol: proto,
			Status:   "decoded",
			Session:  map[string]any{"Stream ID": uint32(1), "Headers": respHeaders},
		}
		if proto == "http3" {
			respEvent.Session = map[string]any{
				"HTTP3 Frames": []map[string]any{{"Frame Type": "HEADERS", "Headers": respHeaders}},
			}
		}
		snap := respEvent.DisplayFieldValues()
		require.False(t, snap.Incomplete, "%s response with content-length 100000 and 13 headers must not mark snapshot Incomplete", proto)
		fm := snap.FieldMap()
		require.Equal(t, []any{"application/octet-stream"}, fm["http.response.content_type"], proto)
		require.NotContains(t, fm, "http.request.content_type", proto)
		require.NotContains(t, fm, "http.request.header.length", proto)

		uriFilter, err := CompileDisplayFilter(`http.request.uri == "/index.html"`)
		require.NoError(t, err)
		res := uriFilter.EvaluateSnapshots([]DisplayFieldSnapshot{snap})
		require.False(t, res.Matched)
		require.NotEqual(t, "field projection incomplete or value not representable by its registered type", res.Reason)
	}

	// HTTP/1.1 complete 70000-byte (> 65535) request body + HTTP/2 5 GiB Content-Length header projection.
	body70k := bytes.Repeat([]byte("a"), 70000)
	req1 := fmt.Sprintf("POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n%s", len(body70k), body70k)
	s, err := NewProtocolSession(DefaultParserBudget())
	require.NoError(t, err)
	evts := append(s.Feed(0, time.Unix(1, 0), []byte(req1)).Events, s.Close("eof")...)
	require.NotEmpty(t, evts)
	snap1 := evts[0].DisplayFieldValues()
	require.False(t, snap1.Incomplete)
	require.Equal(t, []any{uint64(70000)}, snap1.FieldMap()["http.request.header.length"])
	flt1, err := CompileDisplayFilter("http.request.header.length == 70000")
	require.NoError(t, err)
	require.True(t, flt1.Match(evts[0]))

	h2Req5G := &ProtocolEvent{
		Protocol: "http2",
		Status:   "decoded",
		Session: map[string]any{
			"Stream ID": uint32(1),
			"Headers": []map[string]any{
				{"Name": ":method", "Value": "PUT"},
				{"Name": ":path", "Value": "/big.bin"},
				{"Name": "content-length", "Value": "5000000000"},
			},
		},
	}
	snap5G := h2Req5G.DisplayFieldValues()
	require.False(t, snap5G.Incomplete)
	require.Equal(t, []any{uint64(5_000_000_000)}, snap5G.FieldMap()["http.request.header.length"])
}

func TestParseTLSKeyLogLineContinuationBackslash(t *testing.T) {
	randHex := bytes.Repeat([]byte("a1"), 32)
	sec32 := bytes.Repeat([]byte("b2"), 32)
	sec48 := bytes.Repeat([]byte("c3"), 48)
	logText := fmt.Sprintf(
		"# NSS keylog with trailing backslash continuations \\\n"+
			"CLIENT_HANDSHAKE_TRAFFIC_SECRET %s %s\\\n"+
			"SERVER_HANDSHAKE_TRAFFIC_SECRET %s %s \\\r\n"+
			"CLIENT_RANDOM %s %s\\\n",
		randHex, sec32, randHex, sec32, randHex, sec48,
	)
	kl, err := ParseTLSKeyLog(logText)
	require.NoError(t, err)
	var rawRand [32]byte
	for i := range rawRand {
		rawRand[i] = 0xa1
	}
	got, ok := kl.LookupTLSSecret("CLIENT_HANDSHAKE_TRAFFIC_SECRET", rawRand[:])
	require.True(t, ok)
	require.Len(t, got, 32)
	got48, ok := kl.LookupTLSSecret("CLIENT_RANDOM", rawRand[:])
	require.True(t, ok)
	require.Len(t, got48, 48)

	// Double trailing backslash or malformed hex remains rejected without leaking secrets.
	_, err = ParseTLSKeyLog(fmt.Sprintf("CLIENT_RANDOM %s %s\\\\\n", randHex, sec48))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "c3c3c3")
}
