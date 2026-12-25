package pcaputil

import (
	"bytes"
	"encoding/hex"
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestPostgresProbeRejectsLittleEndianBinaryC2AndBogusTypedFrames(t *testing.T) {
	// Anonymized little-endian length-prefixed binary payload modeled after
	// Unit 42 port-2032 stream (0x41 = 65 LE32 length + 65 encrypted bytes
	// starting with 0x99, which previously looked like PostgreSQL 'A' len=153).
	c2Frame1, err := hex.DecodeString("410000009956d498dbd286e3a1bfe870be714638de80eab089b02a64c6a6b080e6f89a9afd9b36c8c87c72acbeff29600102030405060708090a0b0c0d0e0f101112131415")
	require.NoError(t, err)
	require.Len(t, c2Frame1, 69)

	require.Equal(t, ProbeReject, probePostgres(c2Frame1, 64).Verdict)

	// Other near-miss binary prefixes whose leading byte collides with postgresTyped.
	nearMisses := map[string][]byte{
		"X-non-empty-length":     {'X', 0, 0, 0, 12, 1, 2, 3, 4, 5, 6, 7, 8},
		"Z-wrong-length":         {'Z', 0, 0, 0, 8, 'I', 0, 0, 0},
		"Z-invalid-tx-status":    {'Z', 0, 0, 0, 5, 0xff},
		"K-wrong-length":         {'K', 0, 0, 0, 6, 0, 1},
		"R-invalid-auth-method":  {'R', 0, 0, 0, 8, 0, 0, 0, 99},
		"R-auth-ok-wrong-length": {'R', 0, 0, 0, 16, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8},
		"CopyData-raw-midstream": {'d', 0, 0, 0, 12, 0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4},
		"A-empty-channel":        {'A', 0, 0, 0, 10, 0, 0, 0, 1, 0, 0},
		"Q-invalid-utf8-binary":  {'Q', 0, 0, 0, 10, 0xff, 0xfe, 0xfd, 0x80, 0x70, 0x00},
	}
	for name, sample := range nearMisses {
		require.Equal(t, ProbeReject, probePostgres(sample, 64).Verdict, name)
	}

	// Valid midstream typed PostgreSQL messages continue to pass probePostgres.
	validTyped := map[string][]byte{
		"ReadyForQuery":        pgSessionMsg('Z', []byte{'I'}),
		"AuthOK":               pgSessionMsg('R', []byte{0, 0, 0, 0}),
		"AuthMD5":              pgSessionMsg('R', []byte{0, 0, 0, 5, 1, 2, 3, 4}),
		"NotificationResponse": pgSessionMsg('A', []byte{0, 0, 0, 42, 'e', 'v', 't', 0, 'o', 'k', 0}),
		"ParameterStatus":      pgSessionMsg('S', []byte("server_version\x0016.2\x00")),
		"SimpleQuery":          pgSessionMsg('Q', []byte("SELECT 1\x00")),
		"Parse":                pgSessionMsg('P', []byte("s1\x00SELECT $1\x00\x00\x01\x00\x00\x00\x17")),
		"ErrorResponse":        pgSessionMsg('E', []byte("SERROR\x00C42601\x00Msyntax error\x00\x00")),
	}
	for name, sample := range validTyped {
		require.Equal(t, ProbeAccept, probePostgres(sample, 64).Verdict, name)
	}
}

func TestPostgresNativeFreshSYNRejectsTypedOpeningOnNonStandardPort(t *testing.T) {
	// Even if a fresh TCP stream on port 2032 carries bytes shaped like a valid
	// typed PostgreSQL NotificationResponse or Query right after SYN/SYN-ACK/ACK,
	// observed TCP connection opening without Startup/SSL/Cancel must NOT admit
	// PostgreSQL across workers=1 and workers=4.
	c2Frame1, err := hex.DecodeString("410000009956d498dbd286e3a1bfe870be714638de80eab089b02a64c6a6b080e6f89a9afd9b36c8c87c72acbeff29600102030405060708090a0b0c0d0e0f101112131415")
	require.NoError(t, err)
	c2Frame2, err := hex.DecodeString("3f0000009ba6aa221f11e941a00c66312d36f23d371d3bdb828bf17c307ef0e79fc8af5c52d5541ce473ab3d0aeac00102030405060708090a0b0c0d0e0f1011121314")
	require.NoError(t, err)
	require.Len(t, c2Frame2, 67)
	queryLike := pgSessionMsg('Q', []byte("SELECT 1\x00"))

	var pcapBuf bytes.Buffer
	pw := pcapgo.NewWriter(&pcapBuf)
	require.NoError(t, pw.WriteFileHeader(65535, layers.LinkTypeEthernet))
	ts := time.Unix(1700000000, 0)

	clientIP := net.IPv4(192, 0, 2, 10)
	serverIP := net.IPv4(198, 51, 100, 20)

	flow1 := &syntheticTCPConn{
		clientIP: clientIP, serverIP: serverIP,
		clientPort: 49168, serverPort: 2032,
		cSeq: 1000, sSeq: 2000,
	}
	handshakeTCP(t, pw, &ts, flow1)
	sendTCPData(t, pw, &ts, flow1, true, c2Frame1)
	sendTCPData(t, pw, &ts, flow1, false, c2Frame2)
	closeTCP(t, pw, &ts, flow1)

	flow2 := &syntheticTCPConn{
		clientIP: clientIP, serverIP: serverIP,
		clientPort: 49169, serverPort: 2032,
		cSeq: 3000, sSeq: 4000,
	}
	handshakeTCP(t, pw, &ts, flow2)
	sendTCPData(t, pw, &ts, flow2, true, queryLike)
	sendTCPData(t, pw, &ts, flow2, false, []byte{0x01, 0x00, 0x00, 0x00, 0xc1})
	closeTCP(t, pw, &ts, flow2)

	// Contrast with a real fresh-SYN PostgreSQL flow on non-standard port 15432
	// starting with untyped StartupMessage, which MUST still decode cleanly.
	pgFlow := &syntheticTCPConn{
		clientIP: clientIP, serverIP: serverIP,
		clientPort: 49170, serverPort: 15432,
		cSeq: 5000, sSeq: 6000,
	}
	handshakeTCP(t, pw, &ts, pgFlow)
	sendTCPData(t, pw, &ts, pgFlow, true, pgSessionUntyped(196608, []byte("user\x00postgres\x00database\x00app\x00\x00")))
	sendTCPData(t, pw, &ts, pgFlow, false, pgSessionMsg('R', []byte{0, 0, 0, 0}))
	sendTCPData(t, pw, &ts, pgFlow, false, pgSessionMsg('Z', []byte{'I'}))
	sendTCPData(t, pw, &ts, pgFlow, true, pgSessionMsg('Q', []byte("SELECT 1\x00")))
	sendTCPData(t, pw, &ts, pgFlow, false, pgSessionMsg('C', []byte("SELECT 1\x00")))
	sendTCPData(t, pw, &ts, pgFlow, false, pgSessionMsg('Z', []byte{'I'}))
	closeTCP(t, pw, &ts, pgFlow)

	rawPcap := pcapBuf.Bytes()

	for _, workers := range []int{1, 2, 4} {
		pgStatuses := map[string]int{}
		require.NoError(t, ReplayPcap(bytes.NewReader(rawPcap),
			WithTCPReassemblyWorkers(workers),
			WithTCPReassemblyOptions(TCPReassemblyOptions{AllowIncomplete: true, Stream: true}),
			WithOnProtocolMessage(func(e *ProtocolEvent) {
				if e.Protocol == "postgresql" {
					pgStatuses[e.Status]++
					require.Contains(t, []string{"192.0.2.10:49170", "198.51.100.20:15432"}, e.Source, "workers=%d unexpected pg source %s", workers, e.Source)
				}
			}),
		))
		require.Equal(t, map[string]int{"decoded": 6}, pgStatuses, "workers=%d", workers)
	}
}
