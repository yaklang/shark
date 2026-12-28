package pcaputil

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type ftpOrderCapture struct {
	t        *testing.T
	analyzer *PacketAnalyzer
	at       int64
	next     map[[2]uint16]uint32
}

// send emits one IPv4 TCP packet. Port 44000/44001 is the client side.
func (c *ftpOrderCapture) send(src, dst uint16, syn, fin bool, payload string) {
	c.t.Helper()
	client, server := net.IPv4(192, 0, 2, 1).To4(), net.IPv4(192, 0, 2, 2).To4()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: client, DstIP: server}
	if src != 44000 && src != 44001 {
		ip.SrcIP, ip.DstIP = server, client
	}
	key, peer := [2]uint16{src, dst}, [2]uint16{dst, src}
	if syn {
		c.next[key] = 1000
	}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(src), DstPort: layers.TCPPort(dst), Seq: c.next[key], Ack: c.next[peer], SYN: syn, FIN: fin, ACK: c.next[peer] != 0, Window: 65535}
	require.NoError(c.t, tcp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(c.t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp, gopacket.Payload(payload)))
	raw := buf.Bytes()
	c.next[key] += uint32(len(payload))
	if syn || fin {
		c.next[key]++
	}
	c.at++
	require.NoError(c.t, c.analyzer.Feed(raw, gopacket.CaptureInfo{Timestamp: time.Unix(c.at, 0), CaptureLength: len(raw), Length: len(raw)}, layers.LinkTypeRaw))
}

func (c *ftpOrderCapture) open(client, server uint16) {
	c.send(client, server, true, false, "")
	c.send(server, client, true, false, "")
	c.send(client, server, false, false, "")
}

func replayFTPDataOrder(t *testing.T, before, after []string, transfer bool) []*ProtocolEvent {
	t.Helper()
	var events []*ProtocolEvent
	var stats ProtocolStats
	analyzer, err := NewPacketAnalyzer(WithProtocolFTPFileAssembly(4096),
		WithOnProtocolMessage(func(e *ProtocolEvent) { events = append(events, e) }),
		WithOnProtocolStats(func(s ProtocolStats) { stats = s }))
	require.NoError(t, err)
	c := &ftpOrderCapture{t: t, analyzer: analyzer, next: map[[2]uint16]uint32{}}
	c.open(44000, 21)
	c.send(21, 44000, false, false, "220 FTP server ready\r\n")
	c.send(44000, 21, false, false, "USER anonymous\r\n")
	c.send(21, 44000, false, false, "331 Password required\r\n")
	c.send(44000, 21, false, false, "PASV\r\n")
	c.send(21, 44000, false, false, "227 Entering Passive Mode (192,0,2,2,200,1)\r\n")
	c.open(44001, 51201)
	for _, data := range before {
		c.send(51201, 44001, false, false, data)
	}
	if transfer {
		c.send(44000, 21, false, false, "RETR report.bin\r\n")
	}
	for _, data := range after {
		c.send(51201, 44001, false, false, data)
	}
	c.send(51201, 44001, false, true, "")
	c.send(44001, 51201, false, true, "")
	c.send(44001, 51201, false, false, "")
	c.send(51201, 44001, false, false, "")
	if transfer {
		c.send(21, 44000, false, false, "226 complete\r\n")
	}
	require.NoError(t, analyzer.Close())
	require.Zero(t, stats.BufferedBytes)
	return events
}

func TestFTPDataBeforeTransferCommandIsRetained(t *testing.T) {
	binary := string(bytes.Repeat([]byte{0, '\n'}, 50))
	for _, tc := range []struct {
		name          string
		before, after []string
	}{
		{"in-order", nil, []string{"abc", "def"}},
		{"short-first-segment", []string{"abc"}, []string{"def"}},
		{"several-early-segments", []string{"abc", "def"}, []string{"ghi"}},
		{"larger-than-probe-window", []string{binary}, []string{"def"}},
		{"crosses-probe-window", []string{binary[:40], binary[:40]}, []string{"def"}},
		{"whole-file", []string{"abcdef"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want []byte
			for _, part := range append(append([]string(nil), tc.before...), tc.after...) {
				want = append(want, part...)
			}
			var data, file []byte
			var digest any
			for _, e := range replayFTPDataOrder(t, tc.before, tc.after, true) {
				require.Equal(t, "decoded", e.Status, e.Summary)
				if e.Protocol == "ftp-data" {
					require.EqualValues(t, len(data), e.Session["Stream Offset"])
					require.NotEmpty(t, e.SourceBytes.PacketRefs)
					data = append(data, e.Raw...)
				}
				if body, ok := e.Session["File Bytes"].([]byte); ok {
					file, digest = body, e.Session["File SHA256"]
					require.Equal(t, len(want), e.Session["File Byte Count"])
				}
			}
			sum := sha256.Sum256(want)
			require.Equal(t, want, data)
			require.Equal(t, want, file)
			require.Equal(t, hex.EncodeToString(sum[:]), digest)
		})
	}
}

func TestFTPPassiveConnectionWithoutTransferStaysUnbound(t *testing.T) {
	binary := string(bytes.Repeat([]byte{0, '\n'}, 50))
	unrecognized := 0
	for _, e := range replayFTPDataOrder(t, []string{binary, "tail"}, nil, false) {
		require.NotEqual(t, "ftp-data", e.Protocol)
		if e.Protocol == "" {
			require.Equal(t, "unrecognized", e.Status)
			require.Equal(t, len(binary)+len("tail"), e.Session["Observed Bytes"])
			unrecognized++
		}
	}
	require.Equal(t, 1, unrecognized)
}

func TestFTPPassiveConnectionIsStillClassifiedByContent(t *testing.T) {
	found := false
	for _, e := range replayFTPDataOrder(t, []string{"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"}, nil, false) {
		found = found || e.Protocol == "http"
	}
	require.True(t, found, "a passive endpoint alone must not hide a recognized protocol")
}

func TestFTPUnboundPassiveDataIsBoundedByMessageLimit(t *testing.T) {
	a, control := newFTPFileTestParser(t, 1024)
	defer a.closeFTPEndpoints()
	a.config.MaxMessageBytes = 256
	ts := time.Unix(100, 0)
	ftpTestControl(t, control, 0, "PASV\r\n", "PASV", "command", "", 0, ts)
	ftpTestControl(t, control, 1, "227 Entering Passive Mode (192,0,2,2,200,1)\r\n", "Reply", "reply", "PASV", 227, ts)
	data := &binFlow{a: a, id: 2, captureTCP: true, endpoints: [2]string{"192.0.2.1:44001", "192.0.2.2:51201"}}
	for i := 0; i < 10; i++ {
		data.feed(1, bytes.Repeat([]byte{0, '\n'}, 50), ts)
		require.LessOrEqual(t, len(data.directions[1].buffer), 256)
	}
	require.True(t, data.directions[1].stopped)
	require.Empty(t, data.directions[1].buffer)
}
