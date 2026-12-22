package pcaputil

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func newFTPFileTestParser(t *testing.T, limit int) (*binParser, *binFlow) {
	t.Helper()
	return newFTPFileTestParserWithEvents(t, limit, nil)
}

func newFTPFileTestParserWithEvents(t *testing.T, limit int, events *[]*ProtocolEvent) (*binParser, *binFlow) {
	t.Helper()
	c := NewDefaultConfig()
	require.NoError(t, WithProtocolFTPFileAssembly(limit)(c))
	require.NoError(t, WithOnProtocolMessage(func(e *ProtocolEvent) {
		if events != nil {
			*events = append(*events, e)
		}
	})(c))
	require.NoError(t, c.prepareBinParser())
	control := &binFlow{
		a: c.binParser, id: 1, transportFlow: &TrafficFlow{}, ftp: &binFTP{},
		endpoints: [2]string{"192.0.2.1:44000", "192.0.2.2:21"},
	}
	return c.binParser, control
}

func TestFTPFileAssemblyValidation(t *testing.T) {
	_, err := NewPacketAnalyzer(WithProtocolFTPFileAssembly(0))
	require.ErrorContains(t, err, "1..67108864")
	_, err = NewPacketAnalyzer(WithProtocolFTPFileAssembly(MaxFTPFileBytes + 1))
	require.ErrorContains(t, err, "1..67108864")
}

func ftpTestControl(t *testing.T, control *binFlow, dir int, raw, name, role, replyTo string, code int, ts time.Time) *ProtocolEvent {
	t.Helper()
	values := map[string]any{"Packet Name": name, "Role": role}
	if role == "reply" {
		values["Reply Code"] = code
		if replyTo != "" {
			values["In Reply To"] = replyTo
		}
	}
	event := &ProtocolEvent{Timestamp: ts, Raw: []byte(raw), Session: values}
	control.observeFTPDataControl(dir, event)
	return event
}

func runFTPFileTransfer(t *testing.T, command string, limit int, chunks [][]byte, completion int, gap bool) (*ProtocolEvent, *binFlow) {
	return runFTPFileTransferWithResume(t, command, limit, chunks, completion, gap, false)
}

func runFTPFileTransferWithResume(t *testing.T, command string, limit int, chunks [][]byte, completion int, gap, resume bool) (*ProtocolEvent, *binFlow) {
	t.Helper()
	a, control := newFTPFileTestParser(t, limit)
	defer a.closeFTPEndpoints()
	ts := time.Unix(100, 0)
	ftpTestControl(t, control, 0, "PASV\r\n", "PASV", "command", "", 0, ts)
	ftpTestControl(t, control, 1, "227 Entering Passive Mode (192,0,2,2,200,1)\r\n", "Reply", "reply", "PASV", 227, ts)
	if resume {
		ftpTestControl(t, control, 0, "REST 8\r\n", "REST", "command", "", 0, ts)
		ftpTestControl(t, control, 1, "350 Restart position accepted\r\n", "Reply", "reply", "REST", 350, ts)
	}
	ftpTestControl(t, control, 0, command+" report.txt\r\n", command, "command", "", 0, ts)

	data := &binFlow{
		a: a, id: 2, protocol: "ftp-data",
		endpoints: [2]string{"192.0.2.1:44001", "192.0.2.2:51201"},
	}
	data.ftpData = a.matchFTPData(data, ts)
	require.NotNil(t, data.ftpData)
	dataDir := 0
	if command == "RETR" {
		dataDir = 1
	}
	for i, chunk := range chunks {
		if gap && i == 1 {
			data.directions[dataDir].offset++
		}
		data.feed(dataDir, chunk, ts)
	}
	data.closeSession()

	var completionEvent *ProtocolEvent
	if completion != 0 {
		completionEvent = ftpTestControl(t, control, 1, "226 transfer complete\r\n", "Reply", "reply", command, completion, ts)
	}
	return completionEvent, data
}

func TestFTPFileExportRequiresSuccessfulCompletion(t *testing.T) {
	for _, tc := range []struct {
		name       string
		completion int
	}{
		{"complete", 226},
		{"missing-final-reply", 0},
		{"failed-transfer", 426},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event, _ := runFTPFileTransfer(t, "RETR", 1024, [][]byte{[]byte("abc"), []byte("def")}, tc.completion, false)
			if tc.completion != 226 {
				if event != nil {
					_, ok := event.Session["File Bytes"]
					require.False(t, ok)
				}
				return
			}
			require.Equal(t, []byte("abcdef"), event.Session["File Bytes"])
			require.Equal(t, "download", event.Session["File Transfer"])
			require.Equal(t, "RETR", event.Session["FTP Command"])
			require.EqualValues(t, 226, event.Session["FTP Completion Code"])
			require.Equal(t, "192.0.2.2:51201", event.Session["FTP File Source"])
			require.Equal(t, "192.0.2.1:44001", event.Session["FTP File Destination"])
			require.Len(t, event.Session["FTP File Sources"].([]map[string]any), 2)
		})
	}
}

func TestFTPFileExportUploadDirection(t *testing.T) {
	event, _ := runFTPFileTransfer(t, "STOR", 1024, [][]byte{[]byte("upload")}, 250, false)
	require.Equal(t, []byte("upload"), event.Session["File Bytes"])
	require.Equal(t, "upload", event.Session["File Transfer"])
	require.Equal(t, "STOR", event.Session["FTP Command"])
}

func TestFTPFileExportRejectsGapsAndOverflow(t *testing.T) {
	for _, tc := range []struct {
		name   string
		limit  int
		chunks [][]byte
		gap    bool
	}{
		{"offset-gap", 1024, [][]byte{[]byte("abc"), []byte("def")}, true},
		{"file-limit", 3, [][]byte{[]byte("abcd")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event, _ := runFTPFileTransfer(t, "RETR", tc.limit, tc.chunks, 226, tc.gap)
			_, ok := event.Session["File Bytes"]
			require.False(t, ok)
		})
	}
}

func TestFTPFileExportRejectsNonFileCommands(t *testing.T) {
	event, _ := runFTPFileTransfer(t, "APPE", 1024, [][]byte{[]byte("append")}, 226, false)
	_, ok := event.Session["File Bytes"]
	require.False(t, ok)
}

func TestFTPFileExportZeroBytes(t *testing.T) {
	event, _ := runFTPFileTransfer(t, "RETR", 1024, nil, 226, false)
	_, ok := event.Session["File Bytes"]
	require.False(t, ok)
}

func TestFTPFileExportSkipsResumedPartialTransfer(t *testing.T) {
	event, _ := runFTPFileTransferWithResume(t, "RETR", 1024, [][]byte{[]byte("suffix")}, 226, false, true)
	_, ok := event.Session["File Bytes"]
	require.False(t, ok)
}

func TestFTPFileExportEarly226RendezvousAndAbortBoundaries(t *testing.T) {
	t.Run("early-226-midstream-completes-on-clean-fin", func(t *testing.T) {
		var emitted []*ProtocolEvent
		a, control := newFTPFileTestParserWithEvents(t, 4096, &emitted)
		defer a.closeFTPEndpoints()
		ts := time.Unix(200, 0)

		ftpTestControl(t, control, 0, "PASV\r\n", "PASV", "command", "", 0, ts)
		ftpTestControl(t, control, 1, "227 Entering Passive Mode (192,0,2,2,200,1)\r\n", "Reply", "reply", "PASV", 227, ts)
		req := ftpTestControl(t, control, 0, "RETR q.exe\r\n", "RETR", "command", "", 0, ts)

		data := &binFlow{
			a: a, id: 2, protocol: "ftp-data",
			transportFlow: &TrafficFlow{ClientConn: &TrafficConnection{}, ServerConn: &TrafficConnection{}},
			endpoints:     [2]string{"192.0.2.1:44001", "192.0.2.2:51201"},
		}
		data.ftpData = a.matchFTPData(data, ts)
		require.NotNil(t, data.ftpData)

		data.feed(1, []byte("MZ-head-"), ts.Add(time.Millisecond))

		// Control 226 arrives while data stream is still open with bytes in flight.
		earlyReply := ftpTestControl(t, control, 1, "226 Transfer complete.\r\n", "Reply", "reply", "RETR", 226, ts.Add(2*time.Millisecond))
		_, truncated := earlyReply.Session["File Bytes"]
		require.False(t, truncated, "early 226 must not publish truncated in-flight bytes")
		require.Equal(t, true, earlyReply.Session["File Completion Deferred"])

		// Control connection closes after QUIT while ftp-data is still streaming tail bytes.
		a.forgetFTPControl(control.id)

		data.feed(1, []byte("body-"), ts.Add(3*time.Millisecond))
		data.feed(1, []byte("tail"), ts.Add(4*time.Millisecond))
		data.close(TrafficFlowCloseReason_FIN)

		var completed []*ProtocolEvent
		for _, ev := range emitted {
			if ev.Protocol == "ftp" {
				if _, ok := ev.Session["File Bytes"]; ok {
					completed = append(completed, ev)
				}
			}
		}
		require.Len(t, completed, 1)
		file := completed[0]
		want := []byte("MZ-head-body-tail")
		sum := sha256.Sum256(want)
		require.Equal(t, want, file.Session["File Bytes"])
		require.Equal(t, "q.exe", file.Session["Filename"])
		require.Equal(t, len(want), file.Session["File Byte Count"])
		require.Equal(t, hex.EncodeToString(sum[:]), file.Session["File SHA256"])
		require.Equal(t, "download", file.Session["File Transfer"])
		require.Equal(t, req.ID, file.Session["File Request ID"])
		require.Equal(t, earlyReply.ID, file.Session["Completion Reply PDU"])
		require.Equal(t, "192.0.2.2:21", file.Source)
		require.Equal(t, "192.0.2.1:44000", file.Destination)
		fields, err := file.GetFields()
		require.NoError(t, err)
		require.Equal(t, "q.exe", fields["Filename"])
		require.Zero(t, a.ftpFileBytes)
		require.Zero(t, a.stats().BufferedBytes)
	})

	t.Run("early-226-before-first-data-packet", func(t *testing.T) {
		var emitted []*ProtocolEvent
		a, control := newFTPFileTestParserWithEvents(t, 4096, &emitted)
		defer a.closeFTPEndpoints()
		ts := time.Unix(300, 0)

		ftpTestControl(t, control, 0, "PASV\r\n", "PASV", "command", "", 0, ts)
		ftpTestControl(t, control, 1, "227 Entering Passive Mode (192,0,2,2,200,2)\r\n", "Reply", "reply", "PASV", 227, ts)
		ftpTestControl(t, control, 0, "RETR tiny.bin\r\n", "RETR", "command", "", 0, ts)
		earlyReply := ftpTestControl(t, control, 1, "226 Transfer complete.\r\n", "Reply", "reply", "RETR", 226, ts.Add(time.Millisecond))
		_, premature := earlyReply.Session["File Bytes"]
		require.False(t, premature)

		data := &binFlow{
			a: a, id: 3, protocol: "ftp-data",
			transportFlow: &TrafficFlow{ClientConn: &TrafficConnection{}, ServerConn: &TrafficConnection{}},
			endpoints:     [2]string{"192.0.2.1:44002", "192.0.2.2:51202"},
		}
		data.ftpData = a.matchFTPData(data, ts.Add(2*time.Millisecond))
		require.NotNil(t, data.ftpData)
		data.feed(1, []byte("deferred-start-to-finish"), ts.Add(3*time.Millisecond))
		data.close(TrafficFlowCloseReason_FIN)

		var got []byte
		for _, ev := range emitted {
			if b, ok := ev.Session["File Bytes"].([]byte); ok {
				got = b
			}
		}
		require.Equal(t, []byte("deferred-start-to-finish"), got)
		require.Zero(t, a.ftpFileBytes)
	})

	for _, tc := range []struct {
		name          string
		reason        TrafficFlowCloseReason
		incompleteGap bool
	}{
		{"data-rst-after-early-226", TrafficFlowCloseReason_RST, false},
		{"data-inactive-timeout-after-early-226", TrafficFlowCloseReason_INACTIVE, false},
		{"data-reassembly-gap-at-fin", TrafficFlowCloseReason_FIN, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var emitted []*ProtocolEvent
			a, control := newFTPFileTestParserWithEvents(t, 4096, &emitted)
			defer a.closeFTPEndpoints()
			ts := time.Unix(400, 0)

			ftpTestControl(t, control, 0, "PASV\r\n", "PASV", "command", "", 0, ts)
			ftpTestControl(t, control, 1, "227 Entering Passive Mode (192,0,2,2,200,3)\r\n", "Reply", "reply", "PASV", 227, ts)
			ftpTestControl(t, control, 0, "RETR broken.exe\r\n", "RETR", "command", "", 0, ts)

			tf := &TrafficFlow{
				reassemblyIncomplete: tc.incompleteGap,
				ClientConn:           &TrafficConnection{},
				ServerConn:           &TrafficConnection{},
			}
			data := &binFlow{
				a: a, id: 4, protocol: "ftp-data",
				transportFlow: tf,
				endpoints:     [2]string{"192.0.2.1:44003", "192.0.2.2:51203"},
			}
			data.ftpData = a.matchFTPData(data, ts)
			require.NotNil(t, data.ftpData)
			data.feed(1, []byte("partial-prefix"), ts.Add(time.Millisecond))
			ftpTestControl(t, control, 1, "226 Transfer complete.\r\n", "Reply", "reply", "RETR", 226, ts.Add(2*time.Millisecond))
			data.feed(1, []byte("-tail"), ts.Add(3*time.Millisecond))
			data.close(tc.reason)

			for _, ev := range emitted {
				_, ok := ev.Session["File Bytes"]
				require.False(t, ok, "unclean data closure %s must never publish file bytes", tc.name)
			}
			require.Zero(t, a.ftpFileBytes)
			require.Zero(t, a.stats().BufferedBytes)
		})
	}
}

type ftpEarly226Endpoint struct {
	clientIP, serverIP     net.IP
	clientPort, serverPort uint16
	cSeq, sSeq             uint32
}

func writeFTPEarly226Packet(t *testing.T, w *pcapgo.Writer, ts *time.Time, ep *ftpEarly226Endpoint, fromClient, syn, ack, fin, psh bool, payload []byte) {
	t.Helper()
	*ts = ts.Add(time.Millisecond)
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x01},
		DstMAC:       net.HardwareAddr{0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	srcIP, dstIP := ep.clientIP, ep.serverIP
	sport, dport := ep.clientPort, ep.serverPort
	seq, ackNum := ep.cSeq, ep.sSeq
	if !fromClient {
		eth.SrcMAC, eth.DstMAC = eth.DstMAC, eth.SrcMAC
		srcIP, dstIP = ep.serverIP, ep.clientIP
		sport, dport = ep.serverPort, ep.clientPort
		seq, ackNum = ep.sSeq, ep.cSeq
	}
	if !ack {
		ackNum = 0
	}
	ip4 := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: srcIP, DstIP: dstIP}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(sport),
		DstPort: layers.TCPPort(dport),
		Seq:     seq,
		Ack:     ackNum,
		SYN:     syn,
		ACK:     ack,
		FIN:     fin,
		PSH:     psh,
		Window:  65535,
	}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip4))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip4, tcp, gopacket.Payload(payload)))
	adv := uint32(len(payload))
	if syn || fin {
		adv++
	}
	if fromClient {
		ep.cSeq += adv
	} else {
		ep.sSeq += adv
	}
	raw := buf.Bytes()
	require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: *ts, CaptureLength: len(raw), Length: len(raw)}, raw))
}

func TestFTPFileExportEarly226MultiWorkerParity(t *testing.T) {
	var pcapBuf bytes.Buffer
	pw := pcapgo.NewWriter(&pcapBuf)
	require.NoError(t, pw.WriteFileHeader(65535, layers.LinkTypeEthernet))

	ts := time.Unix(1700001000, 0)
	ctrl := &ftpEarly226Endpoint{
		clientIP: net.IPv4(10, 6, 13, 102).To4(), serverIP: net.IPv4(216, 55, 163, 106).To4(),
		clientPort: 49205, serverPort: 21, cSeq: 1000, sSeq: 5000,
	}
	data := &ftpEarly226Endpoint{
		clientIP: net.IPv4(10, 6, 13, 102).To4(), serverIP: net.IPv4(216, 55, 163, 106).To4(),
		clientPort: 49206, serverPort: 51089, cSeq: 20000, sSeq: 80000,
	}
	openConn := func(ep *ftpEarly226Endpoint) {
		writeFTPEarly226Packet(t, pw, &ts, ep, true, true, false, false, false, nil)
		writeFTPEarly226Packet(t, pw, &ts, ep, false, true, true, false, false, nil)
		writeFTPEarly226Packet(t, pw, &ts, ep, true, false, true, false, false, nil)
	}
	sendSeg := func(ep *ftpEarly226Endpoint, fromClient bool, payload []byte) {
		writeFTPEarly226Packet(t, pw, &ts, ep, fromClient, false, true, false, true, payload)
		writeFTPEarly226Packet(t, pw, &ts, ep, !fromClient, false, true, false, false, nil)
	}
	closeConn := func(ep *ftpEarly226Endpoint) {
		writeFTPEarly226Packet(t, pw, &ts, ep, false, false, true, true, false, nil)
		writeFTPEarly226Packet(t, pw, &ts, ep, true, false, true, true, false, nil)
		writeFTPEarly226Packet(t, pw, &ts, ep, false, false, true, false, false, nil)
	}

	openConn(ctrl)
	sendSeg(ctrl, false, []byte("220 FTP Server ready.\r\n"))
	sendSeg(ctrl, true, []byte("USER u\r\n"))
	sendSeg(ctrl, false, []byte("331 Password required\r\n"))
	sendSeg(ctrl, true, []byte("PASS p\r\n"))
	sendSeg(ctrl, false, []byte("230 Logged in\r\n"))
	sendSeg(ctrl, true, []byte("TYPE I\r\n"))
	sendSeg(ctrl, false, []byte("200 Type set to I\r\n"))
	sendSeg(ctrl, true, []byte("PASV\r\n"))
	// 51089 = 199*256 + 145
	sendSeg(ctrl, false, []byte("227 Entering Passive Mode (216,55,163,106,199,145)\r\n"))

	openConn(data)
	sendSeg(ctrl, true, []byte("RETR q.exe\r\n"))
	sendSeg(ctrl, false, []byte("150 Opening BINARY mode data connection for q.exe\r\n"))

	chunk1 := bytes.Repeat([]byte("CHUNK-ONE-"), 120)
	chunk2 := bytes.Repeat([]byte("CHUNK-TWO-"), 140)
	chunk3 := bytes.Repeat([]byte("CHUNK-THREE-"), 160)
	wantBody := bytes.Join([][]byte{chunk1, chunk2, chunk3}, nil)
	wantSHA := sha256.Sum256(wantBody)

	// Deliver chunk 1 before 226, then 226 on port 21 while chunks 2 & 3 and FIN are still in flight.
	sendSeg(data, false, chunk1)
	sendSeg(ctrl, false, []byte("226 Transfer complete.\r\n"))
	sendSeg(data, false, chunk2)
	sendSeg(data, false, chunk3)
	closeConn(data)
	sendSeg(ctrl, true, []byte("QUIT\r\n"))
	sendSeg(ctrl, false, []byte("221 Goodbye.\r\n"))
	closeConn(ctrl)

	rawPCAP := pcapBuf.Bytes()
	var baselineRefs []PacketReference

	for _, workers := range []int{1, 2, 4} {
		t.Run(fmt.Sprintf("workers=%d", workers), func(t *testing.T) {
			var mu sync.Mutex
			var files []*ProtocolEvent
			var finalStats ProtocolStats
			require.NoError(t, ReplayPcap(
				bytes.NewReader(rawPCAP),
				WithTCPReassemblyWorkers(workers),
				WithProtocolFTPFileAssembly(1<<20),
				WithOnProtocolMessage(func(e *ProtocolEvent) {
					if e.Protocol == "ftp" && e.Session != nil {
						if _, ok := e.Session["File Bytes"]; ok {
							mu.Lock()
							files = append(files, e)
							mu.Unlock()
						}
					}
				}),
				WithOnProtocolStats(func(s ProtocolStats) { finalStats = s }),
			))
			require.Len(t, files, 1)
			got := files[0]
			require.Equal(t, wantBody, got.Session["File Bytes"])
			require.Equal(t, hex.EncodeToString(wantSHA[:]), got.Session["File SHA256"])
			require.Equal(t, "q.exe", got.Session["Filename"])
			require.Equal(t, "download", got.Session["File Transfer"])
			bs := got.Session["File Byte Source"].(ByteSource)
			require.Len(t, bs.PacketRefs, 3)
			if baselineRefs == nil {
				baselineRefs = bs.PacketRefs
			} else {
				require.Equal(t, baselineRefs, bs.PacketRefs)
			}
			require.Zero(t, finalStats.BufferedBytes)
		})
	}
}
