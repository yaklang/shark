package pcaputil

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type syntheticTCPConn struct {
	clientIP, serverIP     net.IP
	clientPort, serverPort uint16
	cSeq, sSeq             uint32
	ipv6                   bool
}

func writeSyntheticTCPPacket(t *testing.T, w *pcapgo.Writer, ts time.Time, c *syntheticTCPConn, fromClient bool, syn, ack, fin, psh bool, payload []byte) {
	t.Helper()
	ethType := layers.EthernetTypeIPv4
	if c.ipv6 {
		ethType = layers.EthernetTypeIPv6
	}
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x01},
		DstMAC:       net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x02},
		EthernetType: ethType,
	}
	srcIP, dstIP := c.clientIP, c.serverIP
	sport, dport := c.clientPort, c.serverPort
	seq, ackNum := c.cSeq, c.sSeq
	if !fromClient {
		eth.SrcMAC, eth.DstMAC = eth.DstMAC, eth.SrcMAC
		srcIP, dstIP = c.serverIP, c.clientIP
		sport, dport = c.serverPort, c.clientPort
		seq, ackNum = c.sSeq, c.cSeq
	}
	if !ack {
		ackNum = 0
	}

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

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if c.ipv6 {
		ip6 := &layers.IPv6{
			Version:    6,
			HopLimit:   64,
			NextHeader: layers.IPProtocolTCP,
			SrcIP:      srcIP,
			DstIP:      dstIP,
		}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip6))
		require.NoError(t, gopacket.SerializeLayers(buf, opts, eth, ip6, tcp, gopacket.Payload(payload)))
	} else {
		ip4 := &layers.IPv4{
			Version:  4,
			IHL:      5,
			TTL:      64,
			Protocol: layers.IPProtocolTCP,
			SrcIP:    srcIP,
			DstIP:    dstIP,
		}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip4))
		require.NoError(t, gopacket.SerializeLayers(buf, opts, eth, ip4, tcp, gopacket.Payload(payload)))
	}

	adv := uint32(len(payload))
	if syn || fin {
		adv++
	}
	if fromClient {
		c.cSeq += adv
	} else {
		c.sSeq += adv
	}

	raw := buf.Bytes()
	require.NoError(t, w.WritePacket(gopacket.CaptureInfo{
		Timestamp:     ts,
		CaptureLength: len(raw),
		Length:        len(raw),
	}, raw))
}

func handshakeTCP(t *testing.T, w *pcapgo.Writer, ts *time.Time, c *syntheticTCPConn) {
	t.Helper()
	step := func() time.Time { *ts = ts.Add(time.Millisecond); return *ts }
	writeSyntheticTCPPacket(t, w, step(), c, true, true, false, false, false, nil)
	writeSyntheticTCPPacket(t, w, step(), c, false, true, true, false, false, nil)
	writeSyntheticTCPPacket(t, w, step(), c, true, false, true, false, false, nil)
}

func sendTCPData(t *testing.T, w *pcapgo.Writer, ts *time.Time, c *syntheticTCPConn, fromClient bool, data []byte) {
	t.Helper()
	step := func() time.Time { *ts = ts.Add(time.Millisecond); return *ts }
	writeSyntheticTCPPacket(t, w, step(), c, fromClient, false, true, false, true, data)
	writeSyntheticTCPPacket(t, w, step(), c, !fromClient, false, true, false, false, nil)
}

func closeTCP(t *testing.T, w *pcapgo.Writer, ts *time.Time, c *syntheticTCPConn) {
	t.Helper()
	step := func() time.Time { *ts = ts.Add(time.Millisecond); return *ts }
	writeSyntheticTCPPacket(t, w, step(), c, true, false, true, true, false, nil)
	writeSyntheticTCPPacket(t, w, step(), c, false, false, true, true, false, nil)
	writeSyntheticTCPPacket(t, w, step(), c, true, false, true, false, false, nil)
}

func TestMultiWorkerFTPPassiveDataAndFileAssemblyParity(t *testing.T) {
	for _, controlPort := range []uint16{21, 2121} {
		t.Run(fmt.Sprintf("control_port=%d", controlPort), func(t *testing.T) {
			var pcapBuf bytes.Buffer
			pw := pcapgo.NewWriter(&pcapBuf)
			require.NoError(t, pw.WriteFileHeader(65535, layers.LinkTypeEthernet))

			ts := time.Unix(1700000000, 0)
			clientIP := net.IPv4(10, 6, 13, 102)
			serverIP := net.IPv4(203, 0, 113, 42)

			ctrl := &syntheticTCPConn{
				clientIP: clientIP, serverIP: serverIP,
				clientPort: 49205, serverPort: controlPort,
				cSeq: 1000, sSeq: 5000,
			}
			handshakeTCP(t, pw, &ts, ctrl)
			sendTCPData(t, pw, &ts, ctrl, false, []byte("220 Pure-FTPd ready.\r\n"))
			sendTCPData(t, pw, &ts, ctrl, true, []byte("USER anonymous\r\n"))
			sendTCPData(t, pw, &ts, ctrl, false, []byte("331 Any password will work\r\n"))
			sendTCPData(t, pw, &ts, ctrl, true, []byte("PASS guest@\r\n"))
			sendTCPData(t, pw, &ts, ctrl, false, []byte("230 OK.\r\n"))

			var expectedHashes []string
			// Run multiple passive transfers across varied ephemeral ports so control
			// and data flows hash across distinct workers when workers > 1.
			for idx, pasvPort := range []uint16{51089, 49506, 60899} {
				if idx%2 == 0 {
					sendTCPData(t, pw, &ts, ctrl, true, []byte("PASV\r\n"))
					reply := fmt.Sprintf("227 Entering Passive Mode (203,0,113,42,%d,%d)\r\n", pasvPort>>8, pasvPort&0xff)
					sendTCPData(t, pw, &ts, ctrl, false, []byte(reply))
				} else {
					sendTCPData(t, pw, &ts, ctrl, true, []byte("EPSV\r\n"))
					reply := fmt.Sprintf("229 Extended Passive Mode Entered (|||%d|)\r\n", pasvPort)
					sendTCPData(t, pw, &ts, ctrl, false, []byte(reply))
				}

				filename := fmt.Sprintf("artifact-%d.bin", idx+1)
				sendTCPData(t, pw, &ts, ctrl, true, []byte("RETR "+filename+"\r\n"))

				dataFlow := &syntheticTCPConn{
					clientIP: clientIP, serverIP: serverIP,
					clientPort: 49210 + uint16(idx), serverPort: pasvPort,
					cSeq: 10000 + uint32(idx*1000), sSeq: 20000 + uint32(idx*1000),
				}
				handshakeTCP(t, pw, &ts, dataFlow)
				sendTCPData(t, pw, &ts, ctrl, false, []byte("150 Accepted data connection\r\n"))

				var fullFile bytes.Buffer
				for seg := 0; seg < 12; seg++ {
					chunk := bytes.Repeat([]byte{byte('A' + idx*4 + (seg % 4))}, 512)
					fullFile.Write(chunk)
					sendTCPData(t, pw, &ts, dataFlow, false, chunk)
				}
				sum := sha256.Sum256(fullFile.Bytes())
				expectedHashes = append(expectedHashes, hex.EncodeToString(sum[:]))

				closeTCP(t, pw, &ts, dataFlow)
				sendTCPData(t, pw, &ts, ctrl, false, []byte("226-File successfully transferred\r\n226 0.010 seconds\r\n"))
			}
			closeTCP(t, pw, &ts, ctrl)
			rawPcap := pcapBuf.Bytes()

			type runOutcome struct {
				protoCounts map[string]int
				fileHashes  []string
				flowSigs    []string
			}

			runWorkers := func(workers int) runOutcome {
				out := runOutcome{protoCounts: map[string]int{}}
				err := ReplayPcap(bytes.NewReader(rawPcap),
					WithTCPReassemblyWorkers(workers),
					WithProtocolFTPFileAssembly(1<<20),
					WithOnProtocolMessage(func(e *ProtocolEvent) {
						out.protoCounts[e.Protocol+":"+e.Status]++
						if e.Protocol == "ftp" && e.Session != nil {
							if h, ok := e.Session["File SHA256"].(string); ok && h != "" {
								out.fileHashes = append(out.fileHashes, h)
							}
						}
					}),
					WithOnFlowRecord(func(f *FlowRecord) {
						out.flowSigs = append(out.flowSigs, fmt.Sprintf("%s|%s|pkts=%v|bytes=%v|app=%s|close=%s",
							f.CommunityID, f.Transport, f.Packets, f.Bytes, f.ApplicationProtocol, f.CloseReason))
					}),
				)
				require.NoError(t, err)
				slices.Sort(out.fileHashes)
				slices.Sort(out.flowSigs)
				return out
			}

			wantHashes := slices.Clone(expectedHashes)
			slices.Sort(wantHashes)

			base := runWorkers(1)
			require.Positive(t, base.protoCounts["ftp-data:decoded"])
			require.Zero(t, base.protoCounts[":unrecognized"])
			require.Equal(t, wantHashes, base.fileHashes)

			for _, w := range []int{2, 4} {
				got := runWorkers(w)
				require.Equal(t, base.protoCounts, got.protoCounts, "workers=%d protocol counts drifted", w)
				require.Equal(t, base.fileHashes, got.fileHashes, "workers=%d assembled FTP file hashes drifted", w)
				require.Equal(t, base.flowSigs, got.flowSigs, "workers=%d FlowRecord signatures drifted", w)
			}
		})
	}
}

func TestMultiWorkerSubmitLayersIPv6AndFlagsByteParity(t *testing.T) {
	runPool := func(workers int) []FlowRecord {
		var records []FlowRecord
		conf := NewDefaultConfig()
		require.NoError(t, WithOnFlowRecord(func(f *FlowRecord) { records = append(records, *f) })(conf))
		p := newTrafficPool(context.Background(), TCPReassemblyOptions{Workers: workers, Stream: true, captureReplay: true})
		p.bindCapture(conf)
		p.startWorkers()

		src6 := net.ParseIP("2001:db8::10")
		dst6 := net.ParseIP("2001:db8::20")
		baseTS := time.Unix(1700001000, 0)

		// Simulate layer-submitted IPv6 TCP packets (as emitted after IPv6 fragment
		// reassembly or direct Feed calls) with real 20-byte and 32-byte TCP headers
		// and PSH/URG/ECE/CWR flags.
		pkts := []struct {
			fromClient bool
			seq, ack   uint32
			hdrLen     int
			payload    []byte
			syn, fin   bool
			psh, ece   bool
		}{
			{true, 100, 0, 32, nil, true, false, false, true},
			{false, 500, 101, 32, nil, true, false, false, false},
			{true, 101, 501, 20, []byte("client-hello-fragmented-payload"), false, false, true, false},
			{false, 501, 132, 20, bytes.Repeat([]byte("S"), 600), false, false, true, false},
			{true, 132, 1101, 20, nil, false, true, false, false},
			{false, 1101, 133, 20, nil, false, true, false, false},
		}

		for idx, pk := range pkts {
			s, d := src6, dst6
			sp, dp := layers.TCPPort(54321), layers.TCPPort(443)
			if !pk.fromClient {
				s, d = dst6, src6
				sp, dp = dp, sp
			}
			tcp := &layers.TCP{
				SrcPort: sp,
				DstPort: dp,
				Seq:     pk.seq,
				Ack:     pk.ack,
				SYN:     pk.syn,
				ACK:     !pk.syn || !pk.fromClient,
				FIN:     pk.fin,
				PSH:     pk.psh,
				ECE:     pk.ece,
				Window:  32768,
			}
			tcp.Contents = make([]byte, pk.hdrLen)
			tcp.Payload = pk.payload
			ip6 := &layers.IPv6{
				Version:    6,
				NextHeader: layers.IPProtocolTCP,
				SrcIP:      s,
				DstIP:      d,
				Length:     uint16(pk.hdrLen + len(pk.payload)),
			}
			p.feedEvidence(nil, ip6, tcp, captureEvidence{Ref: PacketReference{Number: uint64(idx + 1)}}, baseTS.Add(time.Duration(idx)*time.Millisecond))
		}
		p.Close()
		if conf.flowRecords != nil {
			conf.flowRecords.close()
		}
		return records
	}

	base := runPool(1)
	require.Len(t, base, 1)
	// Client sent: (40+32) + (40+20+31) + (40+20) = 72 + 91 + 60 = 223 IP bytes.
	// Server sent: (40+32) + (40+20+600) + (40+20) = 72 + 660 + 60 = 792 IP bytes.
	require.Equal(t, [2]uint64{223, 792}, base[0].Bytes)

	for _, w := range []int{2, 4} {
		got := runPool(w)
		require.Equal(t, base, got, "workers=%d IPv6 FlowRecord drifted from workers=1", w)
	}
}
