package pcaputil

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestBACnetBVLLRejectsNearSignatures(t *testing.T) {
	origin := []byte{192, 168, 0, 1, 0xba, 0xc0}
	for name, wire := range map[string][]byte{
		"unknown-result":       bacnetTestPacket(0x00, []byte{0x00, 0x70}),
		"short-result":         bacnetTestPacket(0x00, []byte{0x00}),
		"long-result":          bacnetTestPacket(0x00, []byte{0x00, 0x00, 0x00}),
		"read-bdt-body":        bacnetTestPacket(0x02, []byte{0}),
		"read-fdt-body":        bacnetTestPacket(0x06, []byte{0}),
		"partial-bdt-entry":    bacnetTestPacket(0x01, make([]byte, 15)),
		"partial-bdt-ack":      bacnetTestPacket(0x03, make([]byte, 9)),
		"partial-fdt-ack":      bacnetTestPacket(0x07, make([]byte, 11)),
		"long-register":        bacnetTestPacket(0x05, []byte{0, 60, 0}),
		"short-delete":         bacnetTestPacket(0x08, make([]byte, 5)),
		"empty-secure":         bacnetTestPacket(0x0c, nil),
		"short-secure":         bacnetTestPacket(0x0c, make([]byte, 30)),
		"reserved-function":    bacnetTestPacket(0x0d, []byte{1, 0, 16, 8}),
		"forward-address-only": bacnetTestPacket(0x04, origin),
		"forward-short-npdu":   bacnetTestPacket(0x04, append(bytes.Clone(origin), 1, 0)),
		"forward-npdu-version": bacnetTestPacket(0x04, append(bytes.Clone(origin), 2, 0, 16, 8)),
		"forward-reserved-bit": bacnetTestPacket(0x04, append(bytes.Clone(origin), 1, 0x40, 16, 8)),
		"distribute-no-apdu":   bacnetTestPacket(0x09, []byte{1, 0}),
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

func TestBACnetBVLLAccepted(t *testing.T) {
	for name, c := range map[string]struct {
		wire    []byte
		summary string
		want    map[string]any
	}{
		"read-bdt-ack-empty": {bacnetTestPacket(0x03, nil), "Read-Broadcast-Distribution-Table-Ack", map[string]any{"BDT Entries": []map[string]any{}}},
		"read-fdt-ack-empty": {bacnetTestPacket(0x07, nil), "Read-Foreign-Device-Table-Ack", map[string]any{"FDT Entries": []map[string]any{}}},
		"register-ttl-zero":  {bacnetTestPacket(0x05, []byte{0, 0}), "Register-Foreign-Device", map[string]any{"Time-To-Live": uint16(0)}},
		"secure-bvll":        {bacnetTestPacket(0x0c, make([]byte, 31)), "Secure-BVLL", map[string]any{}},
	} {
		t.Run(name, func(t *testing.T) {
			e := bacnetReplayOne(t, c.wire)
			require.Equal(t, "bacnet", e.Protocol)
			require.Equal(t, "decoded", e.Status, e.Error)
			require.Equal(t, "BACnet/IP "+c.summary, e.Summary)
			session := map[string]any{"BVLC Type": c.wire[0], "BVLC Function": c.wire[1]}
			for k, v := range c.want {
				session[k] = v
			}
			require.Equal(t, session, e.Session)
		})
	}
}

// A forwarded Who-Is from 10.0.0.7:47809 carried by a datagram from the BBMD.
func TestBACnetForwardedNPDUQueryOwnership(t *testing.T) {
	wire := bacnetTestPacket(0x04, []byte{10, 0, 0, 7, 0xba, 0xc1, 1, 0, 16, 8})
	for _, deferred := range []bool{false, true} {
		t.Run(fmt.Sprint(deferred), func(t *testing.T) {
			var all []*ProtocolEvent
			require.NoError(t, ReplayPcap(bytes.NewReader(sessionDatagramPCAP(t, []sessionStep{{dir: 0, wire: wire}}, layers.UDPPort(bacnetIPv4UDPPort))), WithBinParserConfig(BinParserConfig{Deferred: deferred}), WithOnProtocolMessage(func(e *ProtocolEvent) { all = append(all, e) })))
			require.Len(t, all, 1)
			e := all[0]
			want := map[string]any{"BVLC Type": uint8(0x81), "BVLC Function": uint8(4), "BVLC Length": uint16(14), "NPDU Version": uint8(1), "NPDU Control": uint8(0), "APDU": []byte{16, 8}, "APDU Type": "Unconfirmed-Request", "Service Choice": uint8(8), "Service": "Who-Is", "Original Source Address": "10.0.0.7", "Original Source Port": uint16(47809), "Complete BVLC PDU": bytes.Clone(wire)}
			session := map[string]any{"BVLC Type": uint8(0x81), "BVLC Function": uint8(4), "NPDU Control": uint8(0), "APDU": []byte{16, 8}, "APDU Type": "Unconfirmed-Request", "Service Choice": uint8(8), "Service": "Who-Is", "Original Source Address": "10.0.0.7", "Original Source Port": uint16(47809)}
			fields, err := e.GetFields()
			require.NoError(t, err)
			require.Equal(t, want, fields)
			require.Equal(t, session, e.Session)
			e.Session, e.Fields, e.Structured = map[string]any{"CALLER": true}, map[string]any{"CALLER": true}, nil
			clear(e.Raw)
			result, err := e.Decode()
			require.NoError(t, err)
			require.Equal(t, map[string]any{"fields": want, "metadata": nil, "session": session}, result)
		})
	}
}

func TestBACnetBVLLQueryOwnership(t *testing.T) {
	wire := bacnetTestPacket(0x05, []byte{0x0e, 0x10})
	for _, deferred := range []bool{false, true} {
		t.Run(fmt.Sprint(deferred), func(t *testing.T) {
			var all []*ProtocolEvent
			require.NoError(t, ReplayPcap(bytes.NewReader(sessionDatagramPCAP(t, []sessionStep{{dir: 0, wire: wire}}, layers.UDPPort(bacnetIPv4UDPPort))), WithBinParserConfig(BinParserConfig{Deferred: deferred}), WithOnProtocolMessage(func(e *ProtocolEvent) { all = append(all, e) })))
			require.Len(t, all, 1)
			e := all[0]
			require.Equal(t, map[bool]string{false: "decoded", true: "deferred"}[deferred], e.Status)
			want := map[string]any{"BVLC Type": uint8(0x81), "BVLC Function": uint8(5), "BVLC Length": uint16(6), "Time-To-Live": uint16(3600), "Complete BVLC PDU": bytes.Clone(wire)}
			session := map[string]any{"BVLC Type": uint8(0x81), "BVLC Function": uint8(5), "Time-To-Live": uint16(3600)}
			fields, err := e.GetFields()
			require.NoError(t, err)
			require.Equal(t, want, fields)
			fields["Time-To-Live"] = uint16(1)
			e.Session, e.Fields, e.Structured = map[string]any{"CALLER": true}, map[string]any{"CALLER": true}, nil
			clear(e.Raw)
			result, err := e.Decode()
			require.NoError(t, err)
			require.Equal(t, map[string]any{"fields": want, "metadata": nil, "session": session}, result)
		})
	}
}
