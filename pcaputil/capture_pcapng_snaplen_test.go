package pcaputil

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func buildMinimalEthUDPAndTCP(t *testing.T) (udpFrame, tcpFrame []byte) {
	t.Helper()
	serialize := func(l ...gopacket.SerializableLayer) []byte {
		buf := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
		require.NoError(t, gopacket.SerializeLayers(buf, opts, l...))
		return append([]byte(nil), buf.Bytes()...)
	}
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ipUDP := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(10, 0, 0, 1), DstIP: net.IPv4(10, 0, 0, 2)}
	udp := &layers.UDP{SrcPort: 12345, DstPort: 53}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ipUDP))
	udpFrame = serialize(eth, ipUDP, udp, gopacket.Payload([]byte("hello")))

	ipTCP := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(10, 0, 0, 1), DstIP: net.IPv4(10, 0, 0, 2)}
	tcp := &layers.TCP{SrcPort: 54321, DstPort: 80, SYN: true}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ipTCP))
	tcpFrame = serialize(eth, ipTCP, tcp)
	return udpFrame, tcpFrame
}

func TestOpenPcapngZeroSnaplenWithBPF(t *testing.T) {
	if !nativeCaptureAvailable() {
		t.Skip("native capture driver unavailable")
	}
	udpFrame, tcpFrame := buildMinimalEthUDPAndTCP(t)
	var b bytes.Buffer
	w, err := pcapgo.NewNgWriter(&b, layers.LinkTypeEthernet)
	require.NoError(t, err)
	for i, raw := range [][]byte{udpFrame, tcpFrame} {
		ci := gopacket.CaptureInfo{Timestamp: time.Unix(1700000000+int64(i), 0), CaptureLength: len(raw), Length: len(raw)}
		require.NoError(t, w.WritePacket(ci, raw))
	}
	require.NoError(t, w.Flush())

	// Confirm the input file really uses snaplen=0 (unlimited per pcapng spec).
	r, err := pcapgo.NewNgReader(bytes.NewReader(b.Bytes()), pcapgo.DefaultNgReaderOptions)
	require.NoError(t, err)
	iface, err := r.Interface(0)
	require.NoError(t, err)
	require.Zero(t, iface.SnapLength)

	path := filepath.Join(t.TempDir(), "zero-snaplen.pcapng")
	require.NoError(t, os.WriteFile(path, b.Bytes(), 0o600))

	var allCount int
	require.NoError(t, OpenPcapFile(path, WithEveryPacket(func(gopacket.Packet) { allCount++ })))
	require.Equal(t, 2, allCount)

	var udpEveryCount int
	require.NoError(t, OpenPcapFile(path, WithBPFFilter("udp"), WithEveryPacket(func(gopacket.Packet) { udpEveryCount++ })))
	require.Equal(t, 1, udpEveryCount)

	var udpFastCount int
	require.NoError(t, OpenPcapFile(path, WithBPFFilter("udp"), WithOnUDPDatagram(func(UDPDatagramObservation) { udpFastCount++ })))
	require.Equal(t, 1, udpFastCount)

	var handleFilterCount int
	require.NoError(t, OpenPcapFile(path,
		WithNetInterfaceCreated(func(h *PcapHandleWrapper) { require.NoError(t, h.SetBPFFilter("tcp")) }),
		WithEveryPacket(func(gopacket.Packet) { handleFilterCount++ }),
	))
	require.Equal(t, 1, handleFilterCount)

	require.Error(t, OpenPcapFile(path, WithBPFFilter("not a valid bpf expression")))

	bpf, err := CompileNativeBPF(layers.LinkTypeEthernet, 0, "udp")
	require.NoError(t, err)
	require.True(t, bpf.Matches(gopacket.CaptureInfo{CaptureLength: len(udpFrame), Length: len(udpFrame)}, udpFrame))
	require.False(t, bpf.Matches(gopacket.CaptureInfo{CaptureLength: len(tcpFrame), Length: len(tcpFrame)}, tcpFrame))
}
