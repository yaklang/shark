package sharkcli

import (
	"context"
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func buildInnerEthernetARP(t *testing.T, vlanID uint16) []byte {
	t.Helper()
	ethType := layers.EthernetTypeARP
	if vlanID != 0 {
		ethType = layers.EthernetTypeDot1Q
	}
	innerEth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x00, 0x30, 0x88, 0x01, 0x00, 0x02},
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		EthernetType: ethType,
	}
	arp := &layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   []byte{0x00, 0x30, 0x88, 0x01, 0x00, 0x02},
		SourceProtAddress: []byte{192, 168, 203, 5},
		DstHwAddress:      []byte{0, 0, 0, 0, 0, 0},
		DstProtAddress:    []byte{192, 168, 203, 3},
	}
	buf := gopacket.NewSerializeBuffer()
	if vlanID != 0 {
		dot1q := &layers.Dot1Q{VLANIdentifier: vlanID, Type: layers.EthernetTypeARP}
		require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, innerEth, dot1q, arp))
	} else {
		require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, innerEth, arp))
	}
	return buf.Bytes()
}

func wrapUDPTunnel(t *testing.T, srcIP, dstIP string, srcPort, dstPort uint16, tunnelPayload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    net.ParseIP(srcIP).To4(),
		DstIP:    net.ParseIP(dstIP).To4(),
	}
	udp := &layers.UDP{SrcPort: layers.UDPPort(srcPort), DstPort: layers.UDPPort(dstPort)}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload(tunnelPayload)))
	return buf.Bytes()
}

func TestAdmittedVXLANAndGeneveInnerL2ARPPreserveTunnelLayerStack(t *testing.T) {
	innerARP := buildInnerEthernetARP(t, 0)
	innerVLANARP := buildInnerEthernetARP(t, 10)
	singleVXLAN := wrapUDPTunnel(t, "192.168.202.1", "192.168.203.1", 42710, 4789, append([]byte{0x08, 0, 0, 0, 0, 0, 100, 0}, innerARP...))
	vxlanDot1Q := wrapUDPTunnel(t, "192.168.202.1", "192.168.203.1", 42710, 4789, append([]byte{0x08, 0, 0, 0, 0, 0, 100, 0}, innerVLANARP...))
	geneveTEB := wrapUDPTunnel(t, "192.168.202.1", "192.168.203.1", 42710, 6081, append([]byte{0x00, 0x00, 0x65, 0x58, 0x00, 0x00, 200, 0x00}, innerARP...))

	src, err := openOffline(fixture(t, "tunnel-inner-l2-arp.pcap", singleVXLAN, vxlanDot1Q, geneveTEB), "")
	require.NoError(t, err)
	defer src.Close()
	session := startCapture(context.Background(), src, captureConfig{}, false)
	var rows []packetSummary
	for pkt := range session.packets {
		rows = append(rows, summarize(pkt))
	}
	require.NoError(t, session.result())
	require.Len(t, rows, 3)

	wantStacks := [][]string{
		{"Ethernet", "IPv4", "UDP", "VXLAN", "Ethernet", "ARP"},
		{"Ethernet", "IPv4", "UDP", "VXLAN", "Ethernet", "Dot1Q", "ARP"},
		{"Ethernet", "IPv4", "UDP", "Geneve", "Ethernet", "ARP"},
	}
	for i, want := range wantStacks {
		require.Equal(t, "ARP", rows[i].Protocol, "row=%d", i)
		require.Equal(t, "decoded", rows[i].ProtocolStatus, "row=%d", i)
		require.Equal(t, "protocol message", rows[i].ProtocolScope, "row=%d", i)
		require.Empty(t, rows[i].Transport, "row=%d", i)
		require.Zero(t, rows[i].SourcePort, "row=%d", i)
		require.Zero(t, rows[i].DestinationPort, "row=%d", i)
		require.Equal(t, want, rows[i].Layers, "row=%d", i)
		require.Equal(t, want, rows[i].ProtocolStack, "row=%d", i)
		require.Equal(t, "192.168.202.1", rows[i].Source, "row=%d", i)
		require.Equal(t, "192.168.203.1", rows[i].Destination, "row=%d", i)
	}
}

func TestRejectedOrSourcePortVXLANCannotExposeSpeculativeInnerL2Stack(t *testing.T) {
	innerARP := buildInnerEthernetARP(t, 0)
	refusedVXLAN := wrapUDPTunnel(t, "198.51.100.1", "198.51.100.2", 55000, 4789, append([]byte{0x00, 0, 0, 0, 0, 0, 42, 0}, innerARP...))
	innerSourcePort4789 := wrapUDPTunnel(t, "172.16.0.1", "172.16.0.2", 4789, 55000, append([]byte{0x08, 0, 0, 0, 0, 0, 99, 0}, innerARP...))
	outerValidInnerSourceHint := wrapUDPTunnel(t, "10.0.0.1", "10.0.0.2", 52000, 4789, append([]byte{0x08, 0, 0, 0, 0, 0, 100, 0}, innerSourcePort4789...))
	singleVXLAN := wrapUDPTunnel(t, "192.168.202.1", "192.168.203.1", 42710, 4789, append([]byte{0x08, 0, 0, 0, 0, 0, 100, 0}, innerARP...))
	doubleVXLANL2 := wrapUDPTunnel(t, "10.0.0.1", "10.0.0.2", 51000, 4789, append([]byte{0x08, 0, 0, 0, 0, 0, 77, 0}, singleVXLAN...))

	src, err := openOffline(fixture(t, "tunnel-inner-l2-negative.pcap", refusedVXLAN, outerValidInnerSourceHint, doubleVXLANL2), "")
	require.NoError(t, err)
	defer src.Close()
	session := startCapture(context.Background(), src, captureConfig{}, false)
	var rows []packetSummary
	for pkt := range session.packets {
		rows = append(rows, summarize(pkt))
	}
	require.NoError(t, session.result())
	require.Len(t, rows, 3)

	require.Equal(t, "IPv4", rows[0].Protocol)
	require.Equal(t, "limited", rows[0].ProtocolStatus)
	require.NotContains(t, rows[0].ProtocolStack, "VXLAN")
	require.NotContains(t, rows[0].ProtocolStack, "ARP")

	require.Equal(t, "udp", rows[1].Transport)
	require.EqualValues(t, 4789, rows[1].SourcePort)
	require.EqualValues(t, 55000, rows[1].DestinationPort)
	require.Equal(t, []string{"Ethernet", "IPv4", "UDP", "VXLAN", "Ethernet", "IPv4", "UDP"}, rows[1].Layers)
	require.NotContains(t, rows[1].ProtocolStack, "ARP")

	require.Equal(t, "IPv4", rows[2].Protocol)
	require.Equal(t, "limited", rows[2].ProtocolStatus)
	require.NotContains(t, rows[2].ProtocolStack, "ARP")
}
