package pcaputil

import (
	"bytes"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func feedQinQ(raw []byte) []byte {
	raw = n14AuditVLAN(n14AuditVLAN(raw, 42), 0xb123)
	raw[12], raw[13] = 0x88, 0xa8
	return raw
}

func feedInfo(raw []byte) gopacket.CaptureInfo {
	return gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 1234), CaptureLength: len(raw), Length: len(raw)}
}

// Time one ACK on an existing flow, without pcap I/O or application parsing.
func BenchmarkPacketAnalyzerFeed(b *testing.B) {
	wire := binTestPcap(b, []tcpStep{{syn: true}, {seq: 1}}, 443, false, false)
	r, err := NewCaptureReader(bytes.NewReader(wire))
	require.NoError(b, err)
	syn, _, err := r.ReadPacketData()
	require.NoError(b, err)
	ack, _, err := r.ReadPacketData()
	require.NoError(b, err)
	for _, name := range []string{"Ethernet", "VLAN", "QinQ", "BeforeTransport"} {
		b.Run(name, func(b *testing.B) {
			first, raw := syn, ack
			var observed int
			opts := []CaptureOption{WithTCPReassemblyWorkers(1), WithCaptureReplayClock()}
			switch name {
			case "VLAN":
				first, raw = n14AuditVLAN(syn, 42), n14AuditVLAN(ack, 42)
			case "QinQ":
				first, raw = feedQinQ(syn), feedQinQ(ack)
			case "BeforeTransport":
				opts = append(opts, WithBeforeTransportPacket(func(p gopacket.Packet) {
					if p.TransportLayer() != nil {
						observed++
					}
				}))
			}
			a, err := NewPacketAnalyzer(opts...)
			require.NoError(b, err)
			require.NoError(b, a.Feed(first, feedInfo(first), layers.LinkTypeEthernet))
			ci := feedInfo(raw)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := a.Feed(raw, ci, layers.LinkTypeEthernet); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			require.NoError(b, a.Close())
			if name == "BeforeTransport" {
				require.Equal(b, b.N+1, observed)
			}
		})
	}
}

func TestPacketAnalyzerTaggedParity(t *testing.T) {
	dns := tunnelAdmissionWire(t, "", 0, "", false, 0, false)
	ip6, udp, _ := n14AuditTransport(t, false, 123)
	tcp, segment, _ := n14AuditTransport(t, true, 0)
	geneve := tunnelAdmissionWire(t, "geneve", 5013, "198.51.100.1", false, 1, false)
	raws := [][]byte{
		feedQinQ(dns), n14AuditVLAN(dns, 0), dns, feedQinQ(append(ip6, udp...)),
		n14AuditVLAN(append(tcp, segment...), 99), feedQinQ(geneve),
		feedQinQ(dns[:17]), feedQinQ(dns)[:17], n14AuditVLAN(feedQinQ(dns), 1),
	}
	type result struct {
		events   []*ProtocolEvent
		udp      []UDPDatagramObservation
		stats    ProtocolStats
		assembly TCPReassemblyStats
	}
	run := func(extra ...CaptureOption) result {
		var got result
		opts := []CaptureOption{
			WithCaptureReplayClock(), WithTCPReassemblyOptions(TCPReassemblyOptions{Workers: 1, AllowIncomplete: true}),
			WithOnProtocolMessage(func(e *ProtocolEvent) { got.events = append(got.events, e) }),
			WithOnProtocolStats(func(s ProtocolStats) { got.stats = s }),
			WithOnTCPReassemblyStats(func(s TCPReassemblyStats) { got.assembly = s }),
			WithOnUDPDatagram(func(o UDPDatagramObservation) {
				o.Payload = bytes.Clone(o.Payload)
				got.udp = append(got.udp, o)
			}),
		}
		a, err := NewPacketAnalyzer(append(opts, extra...)...)
		require.NoError(t, err)
		for i, frame := range raws {
			raw := bytes.Clone(frame)
			if i%2 == 0 {
				ref := PacketReference{Number: uint64(i + 10), Domain: CaptureDomain{Section: 2, Interface: 3, Encapsulation: "/outer"}}
				err = a.FeedWithReference(raw, feedInfo(raw), layers.LinkTypeEthernet, ref)
			} else {
				err = a.Feed(raw, feedInfo(raw), layers.LinkTypeEthernet)
			}
			require.NoError(t, err)
			clear(raw)
		}
		require.NoError(t, a.Close())
		for _, e := range got.events {
			e.plan = nil
		}
		return got
	}
	var retained []gopacket.Packet
	want := run(WithEveryPacket(func(p gopacket.Packet) { retained = append(retained, p) }))
	require.Len(t, retained, len(raws))
	for i, p := range retained {
		require.Equal(t, raws[i], p.Data())
	}
	require.Equal(t, "/outer/vlan:291/vlan:42", want.events[0].Domain.Encapsulation)
	require.NotZero(t, want.assembly.DecodeErrors)
	require.Equal(t, want, run())
	var refs []PacketReference
	observed := run(WithBeforeTransportPacket(func(p gopacket.Packet) {
		refs = append(refs, CapturePacketEvidence(p))
	}))
	require.Equal(t, want, observed)
	require.Equal(t, want.events[0].SourceBytes.PacketRefs[0], refs[0])
}

func TestPacketAnalyzerUDPOnlyL2TP(t *testing.T) {
	control := l2tp3TestControl(true, 12, 1, 1, 6)
	frame := l2tp3NativeFrame(t, control, true, false)
	var refs []PacketReference
	a, err := NewPacketAnalyzer(WithOnUDPDatagram(func(o UDPDatagramObservation) {
		refs = append(refs, o.Refs...)
	}))
	require.NoError(t, err)
	for _, raw := range [][]byte{frame, feedQinQ(frame)} {
		require.NoError(t, a.Feed(raw, feedInfo(raw), layers.LinkTypeEthernet))
	}
	require.NoError(t, a.Close())
	require.Equal(t, []PacketReference{{Number: 1}}, refs)
}
