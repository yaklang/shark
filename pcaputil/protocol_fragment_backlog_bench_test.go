package pcaputil

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// One Ethernet/IPv4 fragment of a UDP datagram to port 9999. offset and the
// payload length are in bytes; non-final payloads must be multiples of eight.
func ipv4FragmentWire(t testing.TB, id uint16, offset int, more bool, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IP{192, 0, 2, 1}, DstIP: net.IP{192, 0, 2, 2}, Id: id, FragOffset: uint16(offset / 8)}
	if more {
		ip.Flags = layers.IPv4MoreFragments
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	return bytes.Clone(buf.Bytes())
}

// A 48-byte UDP datagram (header included) split into three 16-byte fragments.
func ipv4FragmentDatagram(t testing.TB, id uint16) [][]byte {
	t.Helper()
	udp := make([]byte, 48)
	udp[0], udp[1], udp[2], udp[3], udp[5] = 0x30, 0x39, 0x27, 0x0f, 48
	for i := 8; i < len(udp); i++ {
		udp[i] = byte(id) + byte(i)
	}
	var out [][]byte
	for off := 0; off < len(udp); off += 16 {
		out = append(out, ipv4FragmentWire(t, id, off, off+16 < len(udp), udp[off:off+16]))
	}
	return out
}

// Packet loss leaves many datagrams without their last fragment. Each round of
// 16 packets carries one such first fragment, one complete two-fragment UDP
// datagram and 13 unfragmented DNS queries; at 2,500 packets/s over 64s the
// pending table fills the default 4,096-set budget and expires continuously.
func fragmentBacklogCapture(b testing.TB) ([]byte, int) {
	var out bytes.Buffer
	w := pcapgo.NewWriter(&out)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		b.Fatal(err)
	}
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IP{192, 0, 2, 3}, DstIP: net.IP{192, 0, 2, 53}}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 53}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		b.Fatal(err)
	}
	query := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1}
	buf := gopacket.NewSerializeBuffer()
	at := time.Unix(1700000000, 0)
	packets := 0
	write := func(raw []byte) {
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}, raw); err != nil {
			b.Fatal(err)
		}
		at = at.Add(400 * time.Microsecond)
		packets++
	}
	var id uint16
	for round := 0; round < 10000; round++ {
		id++
		write(ipv4FragmentDatagram(b, id)[0]) // its later fragments are lost
		id++
		whole := ipv4FragmentDatagram(b, id)
		write(whole[0])
		write(ipv4FragmentWire(b, id, 16, false, append(bytes.Clone(whole[1][34:]), whole[2][34:]...)))
		for i := 0; i < 13; i++ {
			query[0], query[1] = byte(round), byte(i)
			udp.SrcPort = layers.UDPPort(40000 + i)
			buf.Clear()
			if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload(query)); err != nil {
				b.Fatal(err)
			}
			write(bytes.Clone(buf.Bytes()))
		}
	}
	return out.Bytes(), packets
}

func BenchmarkIPFragmentBacklog(b *testing.B) {
	pcap, packets := fragmentBacklogCapture(b)
	b.SetBytes(int64(len(pcap)))
	b.ReportAllocs()
	b.ResetTimer()
	var codes map[string]int
	for n := 0; n < b.N; n++ {
		codes = map[string]int{}
		if err := ReplayPcap(bytes.NewReader(pcap), WithTCPReassemblyWorkers(1), WithBinParser(func(e *BinParserEvent) { codes[e.Protocol+"/"+e.ExpertCode]++ })); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	if codes["dns/"] != 130000 || codes["ip/FragmentTimeout"] == 0 || codes["ip/FragmentSessionBudget"] == 0 {
		b.Fatalf("unexpected events: %v", codes)
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(packets), "ns/packet")
}
