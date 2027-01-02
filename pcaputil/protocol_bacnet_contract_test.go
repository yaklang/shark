package pcaputil

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type bacnetFrame struct {
	frame            string
	src, dst, hex    string
	srcPort, dstPort uint16
}

func bacnetHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// bacnetFrameEvents replays the payloads as one UDP capture. Every frame must
// decode as BACnet and keep its exact wire bytes.
func bacnetFrameEvents(t *testing.T, frames []bacnetFrame) map[string]*ProtocolEvent {
	t.Helper()
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, d := range frames {
		src, dst := netip.MustParseAddr(d.src), netip.MustParseAddr(d.dst)
		eth := &layers.Ethernet{SrcMAC: []byte{2, 0, 0, 0, 0, 1}, DstMAC: []byte{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
		udp := &layers.UDP{SrcPort: layers.UDPPort(d.srcPort), DstPort: layers.UDPPort(d.dstPort)}
		var ip interface {
			gopacket.NetworkLayer
			gopacket.SerializableLayer
		} = &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: src.AsSlice(), DstIP: dst.AsSlice()}
		if src.Is6() {
			eth.EthernetType = layers.EthernetTypeIPv6
			ip = &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: src.AsSlice(), DstIP: dst.AsSlice()}
		}
		require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
		out := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(out, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload(bacnetHex(t, d.hex))))
		frame := out.Bytes()
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(int64(1000+i), 0), Length: len(frame), CaptureLength: len(frame)}, frame))
	}
	replayed, _, err := binReplay(t, buf.Bytes(), 1)
	require.NoError(t, err)
	require.Len(t, replayed, len(frames))
	events := map[string]*ProtocolEvent{}
	for i, e := range replayed {
		d := frames[i]
		wire := bacnetHex(t, d.hex)
		require.Equal(t, "bacnet", e.Protocol, d.frame)
		require.Equal(t, "decoded", e.Status, "%s: %s", d.frame, e.Error)
		require.Equal(t, wire, e.Fields["Complete BVLC PDU"], d.frame)
		require.Equal(t, uint16(len(wire)), e.Fields["BVLC Length"], d.frame)
		for _, view := range []map[string]any{e.Session, e.Fields} {
			require.Equal(t, wire[0], view["BVLC Type"], d.frame)
			require.Equal(t, wire[1], view["BVLC Function"], d.frame)
		}
		events[d.frame] = e
	}
	return events
}

// BACnet behind routers. Devices on MS/TP trunks reach BACnet/IP through a
// router, so one IP answers for many devices; SNET and SADR tell them apart.
// Values are TShark 4.4.19 answers on the same frames.

// UDP payloads of testing/traces/bacnet_services.pcap from cisagov
// icsnpp-bacnet (BSD-3-Clause), keyed by frame number. 192.168.0.24 is the
// router in front of MS/TP network 3; 192.168.0.50 is the workstation.
var bacnetRoutedFrames = []bacnetFrame{
	{"274", "192.168.0.24", "192.168.0.255", "810b000b01800100020003", 47808, 47808},
	{"287", "192.168.0.24", "192.168.0.255", "810b001c0128ffff000003016cfe1000c40200006c2201e09100212a", 47808, 47808},
	{"331", "192.168.0.24", "192.168.0.255", "810b001c0128ffff000003010afe1000c40200000a2201e09100212a", 47808, 47808},
	{"625", "192.168.0.50", "192.168.0.24", "810a001601240003011dff0203900c0c0200001d194d", 47808, 47808},
	{"626", "192.168.0.24", "192.168.0.50", "810a001e01080003011d30900c0c0200001d194d3e75060031313245313f", 47808, 47808},
	{"632", "192.168.0.24", "192.168.0.50", "810a003001080003011d30930c0c0200001d19793e7518004c6974686f6e6961204c69676874696e672c20496e632e3f", 47808, 47808},
	{"636", "192.168.0.24", "192.168.0.50", "810a002101080003011d30950c0c0200001d19463e75090053595343204d4c583f", 47808, 47808},
	{"638", "192.168.0.24", "192.168.0.50", "810a001d01080003011d30960c0c0200001d192c3e750500322e36323f", 47808, 47808},
}

func TestBACnetContractRouted(t *testing.T) {
	events := bacnetFrameEvents(t, bacnetRoutedFrames)

	// Two devices announce themselves through the same router IP. Global
	// broadcast (DNET 0xFFFF, DLEN 0) has no destination MAC.
	for frame, device := range map[string]uint32{"287": 108, "331": 10} {
		iam := events[frame]
		require.Equal(t, "192.168.0.24:47808", iam.Source)
		require.Equal(t, "I-Am", iam.Session["Service"])
		require.Equal(t, uint16(3), iam.Session["Source Network"])
		require.Equal(t, hex.EncodeToString([]byte{byte(device)}), iam.Session["Source MAC"])
		require.Equal(t, uint16(65535), iam.Session["Destination Network"])
		require.NotContains(t, iam.Session, "Destination MAC")
		require.Equal(t, uint8(254), iam.Session["Hop Count"])
		require.Equal(t, device, iam.Session["Device Instance"])
		require.Equal(t, uint32(480), iam.Session["Max APDU Length Accepted"])
		require.Equal(t, "segmented-both", iam.Session["Segmentation Supported"])
		require.Equal(t, uint32(42), iam.Session["Vendor ID"])
		require.Equal(t, []byte{0x10, 0}, iam.Session["APDU"].([]byte)[:2])
	}

	request := events["625"]
	require.Equal(t, "ReadProperty", request.Session["Service"])
	require.Equal(t, uint16(3), request.Session["Destination Network"])
	require.Equal(t, "1d", request.Session["Destination MAC"])
	require.Equal(t, uint8(255), request.Session["Hop Count"])
	require.NotContains(t, request.Session, "Source Network")

	// Device 29 on MS/TP network 3 answers ReadProperty through the router.
	for frame, want := range map[string][2]string{"626": {"Object Name", "112E1"}, "632": {"Vendor Name", "Lithonia Lighting, Inc."}, "636": {"Model Name", "SYSC MLX"}, "638": {"Firmware Revision", "2.62"}} {
		ack := events[frame]
		require.Equal(t, "ComplexACK", ack.Session["APDU Type"])
		require.Equal(t, uint16(3), ack.Session["Source Network"])
		require.Equal(t, "1d", ack.Session["Source MAC"])
		require.NotContains(t, ack.Session, "Hop Count")
		require.Equal(t, uint32(29), ack.Session["Object Instance"])
		require.Equal(t, want[1], ack.Session[want[0]])
	}

	router := events["274"]
	require.Equal(t, uint8(1), router.Session["Network Message Type"])
	require.Equal(t, "I-Am-Router-To-Network", router.Session["Network Message"])
	require.Equal(t, []uint16{2, 3}, router.Session["Networks"])
	require.NotContains(t, router.Session, "APDU")
	require.NotContains(t, router.Session, "Service")
}
