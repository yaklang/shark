package shark_test

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark"
)

// BACnet/IPv6 (ASHRAE 135 Annex U): BVLC type 0x82 with three-byte virtual
// MAC addresses, multicast to FF02::BAC0 on UDP 47808. No public capture of
// real BACnet/IPv6 traffic was found, so these frames are built from Annex U
// and every value below is the TShark 4.4.19 bvlc.*, bacnet.* and bacapp.*
// answer on the same frames.
//
// A client with VMAC 1234 resolves and reads device 123456 (VMAC 123456);
// a foreign device with VMAC 1000 registers with the BBMD fd00::1 (VMAC 10),
// which forwards a routed I-Am of device 2001 from fd00::1 and a global
// Who-Is from the foreign device.
var contractBVLC6 = []struct {
	frame            string
	src, dst, hex    string
	srcPort, dstPort uint16
}{
	{"U1", "fd00::4d2", "ff02::bac0", "8202000b0004d201001008", 47808, 47808},
	{"U2", "fd00::1:e240", "ff02::bac0", "8202001801e24001001000c40201e2402205c49103220104", 47808, 47808},
	{"U3", "fd00::4d2", "ff02::bac0", "8203000a0004d201e240", 47808, 47808},
	{"U4", "fd00::1:e240", "fd00::4d2", "8205000a01e2400004d2", 47808, 47808},
	{"U5", "fd00::4d2", "fd00::1:e240", "820100170004d201e24001040005010c0c0201e2401946", 47808, 47808},
	{"U6", "fd00::1:e240", "fd00::4d2", "8201002501e2400004d2010030010c0c0201e24019463e750b0042362d43746c2d3030313f", 47808, 47808},
	{"U7", "fd00::4d2", "ff02::bac0", "820600070004d2", 47808, 47808},
	{"U8", "fd00::1:e240", "fd00::4d2", "8207000a01e2400004d2", 47808, 47808},
	{"U9", "2001:db8:2::10", "fd00::1", "820900090003e8003c", 47809, 47808},
	{"U10", "fd00::1", "2001:db8:2::10", "8200000900000a0000", 47808, 47809},
	{"U11", "fd00::1", "2001:db8:2::10", "8200000900000a0090", 47808, 47809},
	{"U12", "fd00::1", "fd00::4d2", "8200000900000a0030", 47808, 47808},
	{"U13", "fd00::1", "fd00::4d2", "8200000900000a0060", 47808, 47808},
	{"U14", "fd00::1", "fd00::4d2", "8200000900000a00a0", 47808, 47808},
	{"U15", "fd00::1", "2001:db8:2::10", "8200000900000a00c0", 47808, 47809},
	{"U16", "fd00::1", "2001:db8:2::10", "8208002d00000afd000000000000000000000000000001bac001080005012a1000c4020007d12201e09103210f", 47808, 47809},
	{"U17", "2001:db8:2::10", "fd00::1", "820c000f0003e80120ffff00ff1008", 47809, 47808},
	{"U18", "fd00::1", "fd00::4d2", "820800210003e820010db8000200000000000000000010bac10120ffff00fe1008", 47808, 47808},
	{"U19", "fd00::1", "ff02::bac0", "8204001c0004d201e240fd000000000000000000000000000020bac0", 47808, 47808},
	{"U20", "fd00::4d2", "fd00::1", "820a00190004d220010db8000200000000000000000010bac1", 47808, 47808},
	{"U21", "fd00::4d2", "ff02::bac0", "8202000a0004d2018000", 47808, 47808},
	{"U22", "fd00::4d2", "fd00::1:e240", "8201000f0004d201e240010020010f", 47808, 47808},
}

func contractBVLC6Events(t *testing.T) map[string]*shark.Event {
	t.Helper()
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, d := range contractBVLC6 {
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv6}
		ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP(d.src), DstIP: net.ParseIP(d.dst)}
		udp := &layers.UDP{SrcPort: layers.UDPPort(d.srcPort), DstPort: layers.UDPPort(d.dstPort)}
		require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
		out := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(out, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload(mustHex(t, d.hex))))
		frame := out.Bytes()
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(int64(1000+i), 0), Length: len(frame), CaptureLength: len(frame)}, frame))
	}
	events := map[string]*shark.Event{}
	i := 0
	_, err := shark.Analyze(context.Background(), bytes.NewReader(buf.Bytes()), func(e *shark.Event) error {
		d := contractBVLC6[i]
		require.Equal(t, "bacnet", e.Protocol, d.frame)
		require.Equal(t, "decoded", e.Status, "%s: %s", d.frame, e.Error)
		require.Equal(t, uint8(0x82), contractAt[uint8](t, e.Fields, "BVLC Type"), d.frame)
		require.Equal(t, uint8(0x82), contractAt[uint8](t, e.Session, "BVLC Type"), d.frame)
		require.Equal(t, mustHex(t, d.hex)[1], contractAt[uint8](t, e.Fields, "BVLC Function"), d.frame)
		require.Equal(t, mustHex(t, d.hex), contractAt[[]byte](t, e.Fields, "Complete BVLC PDU"), d.frame)
		require.Equal(t, uint16(len(d.hex)/2), contractAt[uint16](t, e.Fields, "BVLC Length"), d.frame)
		events[d.frame] = e
		i++
		return nil
	})
	require.NoError(t, err)
	require.Len(t, events, len(contractBVLC6))
	return events
}

// vmacs checks bvlc.virtual_source and bvlc.virtual_dest (Target Virtual
// Address for address resolution) in both views; zero means absent.
func requireBVLC6VMACs(t *testing.T, e *shark.Event, frame string, source, destination, target uint32) {
	t.Helper()
	for _, view := range []map[string]any{e.Session, e.Fields} {
		require.Equal(t, source, contractAt[uint32](t, view, "Source Virtual Address"), frame)
		for key, want := range map[string]uint32{"Destination Virtual Address": destination, "Target Virtual Address": target} {
			if want == 0 {
				require.False(t, contractHas(view, key), "%s %s", frame, key)
				continue
			}
			require.Equal(t, want, contractAt[uint32](t, view, key), "%s %s", frame, key)
		}
	}
}

func TestCoreContractBVLC6NPDU(t *testing.T) {
	events := contractBVLC6Events(t)
	for frame, want := range map[string]struct {
		function            uint8
		source, destination uint32
		control             uint8
		pdu                 string
		service             uint8
		name                string
	}{
		"U1":  {2, 1234, 0, 0x00, "Unconfirmed-Request", 8, "Who-Is"},
		"U2":  {2, 123456, 0, 0x00, "Unconfirmed-Request", 0, "I-Am"},
		"U5":  {1, 1234, 123456, 0x04, "Confirmed-Request", 12, "ReadProperty"},
		"U6":  {1, 123456, 1234, 0x00, "ComplexACK", 12, "ReadProperty"},
		"U22": {1, 1234, 123456, 0x00, "SimpleACK", 15, "WriteProperty"},
	} {
		e := events[frame]
		requireBVLC6VMACs(t, e, frame, want.source, want.destination, 0)
		for _, view := range []map[string]any{e.Session, e.Fields} {
			require.Equal(t, want.function, contractAt[uint8](t, view, "BVLC Function"), frame)
			require.Equal(t, want.control, contractAt[uint8](t, view, "NPDU Control"), frame)
			require.Equal(t, want.pdu, contractAt[string](t, view, "APDU Type"), frame)
			require.Equal(t, want.service, contractAt[uint8](t, view, "Service Choice"), frame)
			require.Equal(t, want.name, contractAt[string](t, view, "Service"), frame)
			require.False(t, contractHas(view, "Original Source Address"), frame)
		}
		require.Equal(t, uint8(1), contractAt[uint8](t, e.Fields, "NPDU Version"), frame)
		require.Equal(t, "BACnet/IPv6 "+want.name, e.Summary, frame)
	}
	require.Equal(t, []byte{0x10, 8}, contractAt[[]byte](t, events["U1"].Fields, "APDU"))

	// bacapp.instance_number 123456, Maximum ADPU Length Accepted 1476,
	// no-segmentation, bacapp.vendor_identifier 260.
	iam := events["U2"]
	require.Equal(t, uint32(123456), contractAt[uint32](t, iam.Session, "Device Instance"))
	require.Equal(t, uint32(1476), contractAt[uint32](t, iam.Session, "Max APDU Length Accepted"))
	require.Equal(t, "no-segmentation", contractAt[string](t, iam.Session, "Segmentation Supported"))
	require.Equal(t, uint32(260), contractAt[uint32](t, iam.Session, "Vendor ID"))

	// bacapp.property_identifier 70: model-name UTF-8 'B6-Ctl-001'.
	model := events["U6"]
	require.Equal(t, "B6-Ctl-001", contractAt[string](t, model.Session, "Model Name"))
	require.Equal(t, uint32(123456), contractAt[uint32](t, model.Session, "Object Instance"))
	require.Equal(t, uint32(70), contractAt[uint32](t, model.Session, "Property Identifier"))

	// bacnet.mesgtyp 0: Who-Is-Router-To-Network without a DNET.
	router := events["U21"]
	requireBVLC6VMACs(t, router, "U21", 1234, 0, 0)
	require.Equal(t, uint8(0x80), contractAt[uint8](t, router.Session, "NPDU Control"))
	require.Equal(t, "Who-Is-Router-To-Network", contractAt[string](t, router.Session, "Network Message"))
	require.False(t, contractHas(router.Fields, "APDU"))
	require.Equal(t, "BACnet/IPv6 Who-Is-Router-To-Network", router.Summary)
}

func TestCoreContractBVLC6Forwarded(t *testing.T) {
	events := contractBVLC6Events(t)

	// bvlc.orig_source_addr and bvlc.orig_source_port name the original
	// source; bvlc.virtual_source is its VMAC, not the BBMD's.
	for frame, want := range map[string]struct {
		function uint8
		vmac     uint32
		ip       string
		port     uint16
	}{
		"U16": {8, 10, "fd00::1", 47808},
		"U18": {8, 1000, "2001:db8:2::10", 47809},
	} {
		e := events[frame]
		requireBVLC6VMACs(t, e, frame, want.vmac, 0, 0)
		for _, view := range []map[string]any{e.Session, e.Fields} {
			require.Equal(t, want.function, contractAt[uint8](t, view, "BVLC Function"), frame)
			require.Equal(t, want.ip, contractAt[string](t, view, "Original Source Address"), frame)
			require.Equal(t, want.port, contractAt[uint16](t, view, "Original Source Port"), frame)
		}
	}

	// Routed I-Am behind the BBMD: bacnet.snet 5, bacnet.sadr_mstp 42,
	// device 2001 of vendor 15, 480-byte APDUs.
	routed := events["U16"]
	require.Equal(t, uint8(0x08), contractAt[uint8](t, routed.Fields, "NPDU Control"))
	require.Equal(t, uint16(5), contractAt[uint16](t, routed.Session, "Source Network"))
	require.Equal(t, "2a", contractAt[string](t, routed.Session, "Source MAC"))
	require.Equal(t, uint32(2001), contractAt[uint32](t, routed.Session, "Device Instance"))
	require.Equal(t, uint32(15), contractAt[uint32](t, routed.Session, "Vendor ID"))
	require.Equal(t, uint32(480), contractAt[uint32](t, routed.Session, "Max APDU Length Accepted"))
	require.Equal(t, "BACnet/IPv6 I-Am", routed.Summary)

	// Forwarded global Who-Is of the foreign device, carried by a datagram
	// from the BBMD: bacnet.dnet 65535, bacnet.hopc 254.
	who := events["U18"]
	require.Equal(t, "[fd00::1]:47808", who.Source)
	require.Equal(t, uint16(65535), contractAt[uint16](t, who.Session, "Destination Network"))
	require.Equal(t, uint8(254), contractAt[uint8](t, who.Session, "Hop Count"))
	require.Equal(t, "Who-Is", contractAt[string](t, who.Session, "Service"))

	// Distribute-Broadcast-To-Network from the foreign device: hop count 255.
	dist := events["U17"]
	requireBVLC6VMACs(t, dist, "U17", 1000, 0, 0)
	require.Equal(t, uint8(12), contractAt[uint8](t, dist.Session, "BVLC Function"))
	require.Equal(t, uint16(65535), contractAt[uint16](t, dist.Session, "Destination Network"))
	require.Equal(t, uint8(255), contractAt[uint8](t, dist.Session, "Hop Count"))
	require.False(t, contractHas(dist.Session, "Original Source Address"))
	require.Equal(t, "BACnet/IPv6 Who-Is", dist.Summary)
}

func TestCoreContractBVLC6Management(t *testing.T) {
	events := contractBVLC6Events(t)
	bvll := func(frame string, function uint8, summary string) *shark.Event {
		e := events[frame]
		require.Equal(t, function, contractAt[uint8](t, e.Session, "BVLC Function"), frame)
		require.Equal(t, "BACnet/IPv6 "+summary, e.Summary, frame)
		require.False(t, contractHas(e.Session, "NPDU Control"), frame)
		require.False(t, contractHas(e.Fields, "NPDU Version"), frame)
		require.False(t, contractHas(e.Fields, "APDU"), frame)
		return e
	}

	requireBVLC6VMACs(t, bvll("U3", 3, "Address-Resolution"), "U3", 1234, 0, 123456)
	requireBVLC6VMACs(t, bvll("U4", 5, "Address-Resolution-ACK"), "U4", 123456, 1234, 0)
	requireBVLC6VMACs(t, bvll("U7", 6, "Virtual-Address-Resolution"), "U7", 1234, 0, 0)
	requireBVLC6VMACs(t, bvll("U8", 7, "Virtual-Address-Resolution-ACK"), "U8", 123456, 1234, 0)

	// The original source of an address resolution the BBMD forwards.
	fwd := bvll("U19", 4, "Forwarded-Address-Resolution")
	requireBVLC6VMACs(t, fwd, "U19", 1234, 0, 123456)
	for _, view := range []map[string]any{fwd.Session, fwd.Fields} {
		require.Equal(t, "fd00::20", contractAt[string](t, view, "Original Source Address"))
		require.Equal(t, uint16(47808), contractAt[uint16](t, view, "Original Source Port"))
	}

	// bvlc.reg_ttl.
	reg := bvll("U9", 9, "Register-Foreign-Device")
	requireBVLC6VMACs(t, reg, "U9", 1000, 0, 0)
	require.Equal(t, uint16(60), contractAt[uint16](t, reg.Fields, "Time-To-Live"))

	// bvlc.fdt_ipv6 and bvlc.fdt_port.
	del := bvll("U20", 10, "Delete-Foreign-Device-Table-Entry")
	require.Equal(t, "2001:db8:2::10", contractAt[string](t, del.Session, "FDT Entry Address"))
	require.Equal(t, uint16(47809), contractAt[uint16](t, del.Session, "FDT Entry Port"))

	// bvlc.result.
	for frame, want := range map[string]struct {
		code uint16
		name string
	}{
		"U10": {0x0000, "Successful completion"},
		"U11": {0x0090, "Register-Foreign-Device NAK"},
		"U12": {0x0030, "Address-Resolution NAK"},
		"U13": {0x0060, "Virtual-Address-Resolution NAK"},
		"U14": {0x00a0, "Delete-Foreign-Device-Table-Entry NAK"},
		"U15": {0x00c0, "Distribute-Broadcast-To-Network NAK"},
	} {
		e := bvll(frame, 0, "BVLC-Result")
		requireBVLC6VMACs(t, e, frame, 10, 0, 0)
		for _, view := range []map[string]any{e.Session, e.Fields} {
			require.Equal(t, want.code, contractAt[uint16](t, view, "Result Code"), frame)
			require.Equal(t, want.name, contractAt[string](t, view, "Result"), frame)
		}
	}
}
