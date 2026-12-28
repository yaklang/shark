package pcaputil

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// BACnet/IP across subnets: a BBMD forwards broadcasts between subnets and
// for registered foreign devices (ASHRAE 135 Annex J). Values are TShark
// 4.4.2 bvlc.*, bacnet.* and bacapp.* answers on the same frames.
//
// Frames S and R are copied from captures/BACnet-BBMD-on-same-subnet.cap
// and captures/BBMD_Results.pcap of kargs-net/kargs-net.github.io (MIT,
// Steve Karg), commit b8e8f1eb83431494555d7ddb9aa982aebfbcb7ba. Frames E
// come from testing/traces/bacnet_error_reject_abort.pcap of cisagov
// icsnpp-bacnet (BSD-3-Clause). TShark has no capture of Read-BDT-Ack,
// Read-FDT-Ack or Delete-FDT-Entry here; frames X are built from Annex J
// and checked against TShark the same way.
var bacnetBVLCFrames = []bacnetFrame{
	{"S1", "192.168.0.134", "192.168.0.24", "81050006ea60", 47808, 47808},
	{"S2", "192.168.0.134", "192.168.0.24", "8109000c0120ffff000e1008", 47808, 47808},
	{"S3", "192.168.0.24", "192.168.0.134", "810000060000", 47808, 47808},
	{"S4", "192.168.0.24", "192.168.0.255", "81040012c0a80086bac00120ffff000e1008", 47808, 47808},
	{"S6", "192.168.0.24", "192.168.0.134", "8104001fc0a80069bac00120ffff000e1000c40200007b2205c49103220104", 47808, 47808},
	{"S10", "192.168.0.24", "192.168.0.134", "8104001ac0a80018bac001001000c4020009612201e091032118", 47808, 47808},
	{"S12", "192.168.0.24", "192.168.0.134", "81040022c0a80018bac00128ffff0065910172fe1000c40201506221329103220104", 47808, 47808},
	{"S14", "192.168.0.24", "192.168.0.134", "81040022c0a80012bac00128ffff0000040156fe1000c4020d7ee82201e091032156", 47808, 47808},
	{"R1", "192.168.1.100", "192.168.1.105", "81010018c0a80164bac0ffffffffc0a802c8bac0ffffffff", 47808, 47808},
	{"R2", "192.168.1.105", "192.168.1.100", "810000060010", 47808, 47808},
	{"R3", "192.168.1.100", "192.168.1.105", "81020004", 47808, 47808},
	{"R4", "192.168.1.105", "192.168.1.100", "810000060020", 47808, 47808},
	{"R5", "192.168.1.100", "192.168.1.105", "81060004", 47808, 47808},
	{"R6", "192.168.1.105", "192.168.1.100", "810000060040", 47808, 47808},
	{"R7", "192.168.1.100", "192.168.1.105", "81050006003c", 47808, 47808},
	{"R8", "192.168.1.105", "192.168.1.100", "810000060030", 47808, 47808},
	{"E32", "10.10.10.10", "192.168.3.100", "81090031010010030a04d21c004000012c004000013e19013f49015901690189009900a900b900ce1e0e19000f19001fcf", 47809, 47808},
	{"E35", "10.10.10.10", "192.168.3.100", "810900160120ffff00ff1006a4d90a0101b40a2c2f33", 47809, 47808},
	{"X1", "10.0.0.1", "10.0.0.2", "81030018c0a80164bac0ffffffffc0a802c8bac0ffffff00", 47808, 47808},
	{"X2", "10.0.0.1", "10.0.0.2", "81070018c0a80069bac0003c005a0a000005bac10e100e2e", 47808, 47808},
	{"X3", "10.0.0.1", "10.0.0.2", "8108000ac0a80069bac0", 47808, 47808},
	{"X4", "10.0.0.1", "10.0.0.2", "810000060050", 47808, 47808},
	{"X5", "10.0.0.1", "10.0.0.2", "810000060060", 47808, 47808},
}

func TestBACnetContractBVLCForwardedNPDU(t *testing.T) {
	events := bacnetFrameEvents(t, bacnetBVLCFrames)

	// bvlc.fwd_ip and bvlc.fwd_port name the device behind the BBMD; the
	// datagram itself comes from the BBMD 192.168.0.24.
	for frame, want := range map[string]struct {
		ip     string
		device uint32
		vendor uint32
	}{
		"S6":  {"192.168.0.105", 123, 260},
		"S10": {"192.168.0.24", 2401, 24},
		"S12": {"192.168.0.24", 86114, 260},
		"S14": {"192.168.0.18", 884456, 86},
	} {
		e := events[frame]
		require.Equal(t, "192.168.0.24:47808", e.Source, frame)
		for _, view := range []map[string]any{e.Session, e.Fields} {
			require.Equal(t, uint8(4), view["BVLC Function"], frame)
			require.Equal(t, want.ip, view["Original Source Address"], frame)
			require.Equal(t, uint16(47808), view["Original Source Port"], frame)
			require.Equal(t, "I-Am", view["Service"], frame)
		}
		require.Equal(t, uint8(1), e.Fields["NPDU Version"], frame)
		require.Equal(t, []byte{0x10, 0}, e.Fields["APDU"].([]byte)[:2], frame)
		require.Equal(t, want.device, e.Session["Device Instance"], frame)
		require.Equal(t, want.vendor, e.Session["Vendor ID"], frame)
		require.Equal(t, "BACnet/IP I-Am", e.Summary, frame)
	}

	// Routed I-Am behind the BBMD: bacnet.snet 26001 and 4, bacnet.sadr_mstp
	// 114 and 86, bacnet.hopc 254.
	for frame, want := range map[string]struct {
		snet uint16
		sadr string
	}{"S12": {26001, "72"}, "S14": {4, "56"}} {
		e := events[frame]
		require.Equal(t, uint8(0x28), e.Fields["NPDU Control"], frame)
		require.Equal(t, want.snet, e.Session["Source Network"], frame)
		require.Equal(t, want.sadr, e.Session["Source MAC"], frame)
		require.Equal(t, uint16(65535), e.Session["Destination Network"], frame)
		require.Equal(t, uint8(254), e.Session["Hop Count"], frame)
	}
	require.Equal(t, uint8(0), events["S10"].Fields["NPDU Control"])
	require.NotContains(t, events["S10"].Session, "Source Network")

	// A forwarded Who-Is: bacnet.dnet 65535, bacnet.hopc 14.
	who := events["S4"]
	require.Equal(t, "192.168.0.134", who.Session["Original Source Address"])
	require.Equal(t, "Who-Is", who.Session["Service"])
	require.Equal(t, uint8(14), who.Session["Hop Count"])
}

func TestBACnetContractBVLCDistributeBroadcast(t *testing.T) {
	events := bacnetFrameEvents(t, bacnetBVLCFrames)
	for frame, want := range map[string]struct {
		control, service uint8
		dnet             uint16
		hops             uint8
	}{
		"S2":  {0x20, 8, 65535, 14},
		"E32": {0x00, 3, 0, 0},
		"E35": {0x20, 6, 65535, 255},
	} {
		e := events[frame]
		require.Equal(t, uint8(9), e.Session["BVLC Function"], frame)
		require.Equal(t, want.control, e.Session["NPDU Control"], frame)
		require.Equal(t, "Unconfirmed-Request", e.Session["APDU Type"], frame)
		require.Equal(t, want.service, e.Session["Service Choice"], frame)
		require.NotContains(t, e.Session, "Original Source Address", frame)
		if want.dnet != 0 {
			require.Equal(t, want.dnet, e.Session["Destination Network"], frame)
			require.Equal(t, want.hops, e.Session["Hop Count"], frame)
		}
	}
}

func TestBACnetContractBVLCManagement(t *testing.T) {
	events := bacnetFrameEvents(t, bacnetBVLCFrames)
	bvll := func(frame string, function uint8, summary string) *ProtocolEvent {
		e := events[frame]
		require.Equal(t, function, e.Session["BVLC Function"], frame)
		require.Equal(t, "BACnet/IP "+summary, e.Summary, frame)
		require.NotContains(t, e.Session, "NPDU Control", frame)
		require.NotContains(t, e.Fields, "NPDU Version", frame)
		require.NotContains(t, e.Fields, "APDU", frame)
		return e
	}

	// bvlc.reg_ttl.
	for frame, ttl := range map[string]uint16{"S1": 60000, "R7": 60} {
		e := bvll(frame, 5, "Register-Foreign-Device")
		require.Equal(t, ttl, e.Session["Time-To-Live"], frame)
		require.Equal(t, ttl, e.Fields["Time-To-Live"], frame)
	}

	// bvlc.result.
	for frame, want := range map[string]struct {
		code uint16
		name string
	}{
		"S3": {0x0000, "Successful completion"},
		"R2": {0x0010, "Write-Broadcast-Distribution-Table NAK"},
		"R4": {0x0020, "Read-Broadcast-Distribution-Table NAK"},
		"R8": {0x0030, "Register-Foreign-Device NAK"},
		"R6": {0x0040, "Read-Foreign-Device-Table NAK"},
		"X4": {0x0050, "Delete-Foreign-Device-Table-Entry NAK"},
		"X5": {0x0060, "Distribute-Broadcast-To-Network NAK"},
	} {
		e := bvll(frame, 0, "BVLC-Result")
		require.Equal(t, want.code, e.Session["Result Code"], frame)
		require.Equal(t, want.name, e.Session["Result"], frame)
	}

	bvll("R3", 2, "Read-Broadcast-Distribution-Table")
	bvll("R5", 6, "Read-Foreign-Device-Table")

	// bvlc.bdt_ip, bvlc.bdt_port and bvlc.bdt_mask.
	write := bvll("R1", 1, "Write-Broadcast-Distribution-Table")
	require.Equal(t, []map[string]any{
		{"Address": "192.168.1.100", "Port": uint16(47808), "Mask": "255.255.255.255"},
		{"Address": "192.168.2.200", "Port": uint16(47808), "Mask": "255.255.255.255"},
	}, write.Session["BDT Entries"])
	ack := bvll("X1", 3, "Read-Broadcast-Distribution-Table-Ack")
	require.Equal(t, []map[string]any{
		{"Address": "192.168.1.100", "Port": uint16(47808), "Mask": "255.255.255.255"},
		{"Address": "192.168.2.200", "Port": uint16(47808), "Mask": "255.255.255.0"},
	}, ack.Fields["BDT Entries"])

	// bvlc.fdt_ip, bvlc.fdt_port, bvlc.fdt_ttl and bvlc.fdt_timeout.
	fdt := bvll("X2", 7, "Read-Foreign-Device-Table-Ack")
	require.Equal(t, []map[string]any{
		{"Address": "192.168.0.105", "Port": uint16(47808), "Time-To-Live": uint16(60), "Time Remaining": uint16(90)},
		{"Address": "10.0.0.5", "Port": uint16(47809), "Time-To-Live": uint16(3600), "Time Remaining": uint16(3630)},
	}, fdt.Session["FDT Entries"])

	del := bvll("X3", 8, "Delete-Foreign-Device-Table-Entry")
	require.Equal(t, "192.168.0.105", del.Session["FDT Entry Address"])
	require.Equal(t, uint16(47808), del.Session["FDT Entry Port"])
}
