package pcaputil

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func bacnet6TestPacket(function uint8, body ...[]byte) []byte {
	wire := []byte{0x82, function, 0, 0}
	for _, b := range body {
		wire = append(wire, b...)
	}
	binary.BigEndian.PutUint16(wire[2:4], uint16(len(wire)))
	return wire
}

func TestBACnetBVLL6RejectsNearSignatures(t *testing.T) {
	vmac, peer := []byte{0, 4, 0xd2}, []byte{1, 0xe2, 0x40}
	address := append(make([]byte, 16), 0xba, 0xc0)
	whoIs := []byte{1, 0, 0x10, 8}
	badLength := bacnet6TestPacket(0x02, vmac, whoIs)
	badLength[3]++
	for name, wire := range map[string][]byte{
		"length-mismatch":          badLength,
		"short-vmac":               bacnet6TestPacket(0x02, vmac[:2]),
		"unknown-result":           bacnet6TestPacket(0x00, vmac, []byte{0, 0x10}),
		"short-result":             bacnet6TestPacket(0x00, vmac, []byte{0}),
		"long-result":              bacnet6TestPacket(0x00, vmac, []byte{0, 0, 0}),
		"short-address-resolution": bacnet6TestPacket(0x03, vmac, peer[:2]),
		"long-address-ack":         bacnet6TestPacket(0x05, vmac, peer, []byte{0}),
		"virtual-resolution-body":  bacnet6TestPacket(0x06, vmac, []byte{0}),
		"short-virtual-ack":        bacnet6TestPacket(0x07, vmac),
		"forwarded-resolution-cut": bacnet6TestPacket(0x04, vmac, peer, address[:17]),
		"long-register":            bacnet6TestPacket(0x09, vmac, []byte{0, 60, 0}),
		"short-delete":             bacnet6TestPacket(0x0a, vmac, address[:17]),
		"short-secure":             bacnet6TestPacket(0x0b, make([]byte, 30)),
		"reserved-function":        bacnet6TestPacket(0x0d, vmac, whoIs),
		"unicast-no-destination":   bacnet6TestPacket(0x01, vmac, peer[:2]),
		"unicast-reserved-bit":     bacnet6TestPacket(0x01, vmac, peer, []byte{1, 0x40, 0x10, 8}),
		"broadcast-npdu-version":   bacnet6TestPacket(0x02, vmac, []byte{2, 0, 0x10, 8}),
		"forward-address-only":     bacnet6TestPacket(0x08, vmac, address),
		"forward-short-address":    bacnet6TestPacket(0x08, vmac, address[:16]),
		"distribute-no-apdu":       bacnet6TestPacket(0x0c, vmac, []byte{1, 0}),
		"annex-j-forwarded-layout": bacnet6TestPacket(0x04, []byte{10, 0, 0, 7, 0xba, 0xc1}, whoIs),
	} {
		t.Run(name, func(t *testing.T) {
			_, ok := inspectBACnetIP(wire, 4096)
			require.False(t, ok)
			e := bacnetReplayOne(t, wire)
			require.NotEqual(t, "bacnet", e.Protocol)
			require.NotEqual(t, "decoded", e.Status)
		})
	}
}

func TestBACnetBVLL6Accepted(t *testing.T) {
	for name, c := range map[string]struct {
		wire    []byte
		summary string
		want    map[string]any
	}{
		"secure-bvll":       {bacnet6TestPacket(0x0b, make([]byte, 31)), "Secure-BVLL", map[string]any{}},
		"register-ttl-zero": {bacnet6TestPacket(0x09, []byte{0, 0, 1}, []byte{0, 0}), "Register-Foreign-Device", map[string]any{"Source Virtual Address": uint32(1), "Time-To-Live": uint16(0)}},
		"vmac-max":          {bacnet6TestPacket(0x06, []byte{0xff, 0xff, 0xff}), "Virtual-Address-Resolution", map[string]any{"Source Virtual Address": uint32(0xffffff)}},
	} {
		t.Run(name, func(t *testing.T) {
			e := bacnetReplayOne(t, c.wire)
			require.Equal(t, "bacnet", e.Protocol)
			require.Equal(t, "decoded", e.Status, e.Error)
			require.Equal(t, "BACnet/IPv6 "+c.summary, e.Summary)
			session := map[string]any{"BVLC Type": c.wire[0], "BVLC Function": c.wire[1]}
			for k, v := range c.want {
				session[k] = v
			}
			require.Equal(t, session, e.Session)
		})
	}
}

// A Who-Is of VMAC 0x0004d2 at [fd00::7]:47809 forwarded by a BBMD.
func TestBACnetBVLL6QueryOwnership(t *testing.T) {
	origin := append(append([]byte{0xfd}, make([]byte, 14)...), 7, 0xba, 0xc1)
	wire := bacnet6TestPacket(0x08, []byte{0, 4, 0xd2}, origin, []byte{1, 0, 0x10, 8})
	for _, deferred := range []bool{false, true} {
		t.Run(fmt.Sprint(deferred), func(t *testing.T) {
			var all []*ProtocolEvent
			require.NoError(t, ReplayPcap(bytes.NewReader(sessionDatagramPCAP(t, []sessionStep{{dir: 0, wire: wire}}, layers.UDPPort(bacnetIPv4UDPPort))), WithBinParserConfig(BinParserConfig{Deferred: deferred}), WithOnProtocolMessage(func(e *ProtocolEvent) { all = append(all, e) })))
			require.Len(t, all, 1)
			e := all[0]
			require.Equal(t, map[bool]string{false: "decoded", true: "deferred"}[deferred], e.Status)
			require.Equal(t, "BACnet/IPv6 Who-Is", e.Summary)
			session := map[string]any{"BVLC Type": uint8(0x82), "BVLC Function": uint8(8), "Source Virtual Address": uint32(0x4d2), "Original Source Address": "fd00::7", "Original Source Port": uint16(47809), "NPDU Control": uint8(0), "APDU": []byte{0x10, 8}, "APDU Type": "Unconfirmed-Request", "Service Choice": uint8(8), "Service": "Who-Is"}
			want := map[string]any{"BVLC Length": uint16(len(wire)), "NPDU Version": uint8(1), "Complete BVLC PDU": bytes.Clone(wire)}
			for k, v := range session {
				want[k] = v
			}
			fields, err := e.GetFields()
			require.NoError(t, err)
			require.Equal(t, want, fields)
			require.Equal(t, session, e.Session)
			fields["Service"] = "changed"
			e.Session, e.Fields, e.Structured = map[string]any{"CALLER": true}, map[string]any{"CALLER": true}, nil
			clear(e.Raw)
			result, err := e.Decode()
			require.NoError(t, err)
			require.Equal(t, map[string]any{"fields": want, "metadata": nil, "session": session}, result)
		})
	}
}
