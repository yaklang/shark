package shark_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark"
)

// BACnet behind routers. Devices on MS/TP trunks reach BACnet/IP through a
// router, so one IP answers for many devices; SNET and SADR tell them apart.
// Values are TShark 4.4.19 answers on the same frames.

// UDP payloads of testing/traces/bacnet_services.pcap from cisagov
// icsnpp-bacnet (BSD-3-Clause), keyed by frame number. 192.168.0.24 is the
// router in front of MS/TP network 3; 192.168.0.50 is the workstation.
var contractBACnetRouted = []struct {
	frame         int
	src, dst, hex string
}{
	{274, "192.168.0.24", "192.168.0.255", "810b000b01800100020003"},
	{287, "192.168.0.24", "192.168.0.255", "810b001c0128ffff000003016cfe1000c40200006c2201e09100212a"},
	{331, "192.168.0.24", "192.168.0.255", "810b001c0128ffff000003010afe1000c40200000a2201e09100212a"},
	{625, "192.168.0.50", "192.168.0.24", "810a001601240003011dff0203900c0c0200001d194d"},
	{626, "192.168.0.24", "192.168.0.50", "810a001e01080003011d30900c0c0200001d194d3e75060031313245313f"},
	{632, "192.168.0.24", "192.168.0.50", "810a003001080003011d30930c0c0200001d19793e7518004c6974686f6e6961204c69676874696e672c20496e632e3f"},
	{636, "192.168.0.24", "192.168.0.50", "810a002101080003011d30950c0c0200001d19463e75090053595343204d4c583f"},
	{638, "192.168.0.24", "192.168.0.50", "810a001d01080003011d30960c0c0200001d192c3e750500322e36323f"},
}

func contractBACnetRoutedEvents(t *testing.T) map[int]*shark.Event {
	t.Helper()
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, d := range contractBACnetRouted {
		payload, err := hex.DecodeString(d.hex)
		require.NoError(t, err)
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP(d.src).To4(), DstIP: net.ParseIP(d.dst).To4()}
		udp := &layers.UDP{SrcPort: 47808, DstPort: 47808}
		require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
		out := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(out, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload(payload)))
		frame := out.Bytes()
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(int64(1000+i), 0), Length: len(frame), CaptureLength: len(frame)}, frame))
	}
	events := map[int]*shark.Event{}
	i := 0
	_, err := shark.Analyze(context.Background(), bytes.NewReader(buf.Bytes()), func(e *shark.Event) error {
		require.Equal(t, "bacnet", e.Protocol)
		require.Equal(t, "decoded", e.Status, e.Error)
		events[contractBACnetRouted[i].frame] = e
		i++
		return nil
	})
	require.NoError(t, err)
	require.Len(t, events, len(contractBACnetRouted))
	return events
}

func TestCoreContractBACnetRouted(t *testing.T) {
	events := contractBACnetRoutedEvents(t)

	// Two devices announce themselves through the same router IP. Global
	// broadcast (DNET 0xFFFF, DLEN 0) has no destination MAC.
	for frame, device := range map[int]uint32{287: 108, 331: 10} {
		iam := events[frame]
		require.Equal(t, "192.168.0.24:47808", iam.Source)
		require.Equal(t, "I-Am", contractAt[string](t, iam.Session, "Service"))
		require.Equal(t, uint16(3), contractAt[uint16](t, iam.Session, "Source Network"))
		require.Equal(t, hex.EncodeToString([]byte{byte(device)}), contractAt[string](t, iam.Session, "Source MAC"))
		require.Equal(t, uint16(65535), contractAt[uint16](t, iam.Session, "Destination Network"))
		require.False(t, contractHas(iam.Session, "Destination MAC"))
		require.Equal(t, uint8(254), contractAt[uint8](t, iam.Session, "Hop Count"))
		require.Equal(t, device, contractAt[uint32](t, iam.Session, "Device Instance"))
		require.Equal(t, uint32(480), contractAt[uint32](t, iam.Session, "Max APDU Length Accepted"))
		require.Equal(t, "segmented-both", contractAt[string](t, iam.Session, "Segmentation Supported"))
		require.Equal(t, uint32(42), contractAt[uint32](t, iam.Session, "Vendor ID"))
		require.Equal(t, []byte{0x10, 0}, contractAt[[]byte](t, iam.Session, "APDU")[:2])
	}

	request := events[625]
	require.Equal(t, "ReadProperty", contractAt[string](t, request.Session, "Service"))
	require.Equal(t, uint16(3), contractAt[uint16](t, request.Session, "Destination Network"))
	require.Equal(t, "1d", contractAt[string](t, request.Session, "Destination MAC"))
	require.Equal(t, uint8(255), contractAt[uint8](t, request.Session, "Hop Count"))
	require.False(t, contractHas(request.Session, "Source Network"))

	// Device 29 on MS/TP network 3 answers ReadProperty through the router.
	for frame, want := range map[int][2]string{626: {"Object Name", "112E1"}, 632: {"Vendor Name", "Lithonia Lighting, Inc."}, 636: {"Model Name", "SYSC MLX"}, 638: {"Firmware Revision", "2.62"}} {
		ack := events[frame]
		require.Equal(t, "ComplexACK", contractAt[string](t, ack.Session, "APDU Type"))
		require.Equal(t, uint16(3), contractAt[uint16](t, ack.Session, "Source Network"))
		require.Equal(t, "1d", contractAt[string](t, ack.Session, "Source MAC"))
		require.False(t, contractHas(ack.Session, "Hop Count"))
		require.Equal(t, uint32(29), contractAt[uint32](t, ack.Session, "Object Instance"))
		require.Equal(t, want[1], contractAt[string](t, ack.Session, want[0]))
	}

	router := events[274]
	require.Equal(t, uint8(1), contractAt[uint8](t, router.Session, "Network Message Type"))
	require.Equal(t, "I-Am-Router-To-Network", contractAt[string](t, router.Session, "Network Message"))
	require.Equal(t, []uint16{2, 3}, contractAt[[]uint16](t, router.Session, "Networks"))
	require.False(t, contractHas(router.Session, "APDU"))
	require.False(t, contractHas(router.Session, "Service"))
}

func TestCoreContractBACnetGlobalBroadcast(t *testing.T) {
	events := contractEvents(t, contractNDPI+"ndpi-bacnet.pcap", "bacnet")
	iams := 0
	for _, e := range events {
		if e.Session["Service"] == "I-Am" && contractHas(e.Session, "Destination Network") {
			iams++
			require.Equal(t, uint16(65535), contractAt[uint16](t, e.Session, "Destination Network"))
			require.Equal(t, uint8(255), contractAt[uint8](t, e.Session, "Hop Count"))
			require.Equal(t, uint32(0), contractAt[uint32](t, e.Session, "Device Instance"))
			require.Equal(t, uint32(260), contractAt[uint32](t, e.Session, "Vendor ID"))
		}
	}
	require.Equal(t, 4, iams)

	numberIs := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Network Message Type"] == uint8(0x13) })
	require.Equal(t, "Network-Number-Is", contractAt[string](t, numberIs.Session, "Network Message"))
	require.Equal(t, []uint16{0}, contractAt[[]uint16](t, numberIs.Session, "Networks"))
}
