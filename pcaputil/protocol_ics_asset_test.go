package pcaputil

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func icsAssetHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func icsAssetDatagrams(t *testing.T, port layers.UDPPort, wires ...[]byte) []*ProtocolEvent {
	t.Helper()
	steps := make([]sessionStep, len(wires))
	for i, w := range wires {
		steps[i] = sessionStep{dir: i % 2, wire: w}
	}
	var all []*ProtocolEvent
	require.NoError(t, ReplayPcap(bytes.NewReader(sessionDatagramPCAP(t, steps, port)), WithOnProtocolMessage(func(e *ProtocolEvent) { all = append(all, e) })))
	require.Len(t, all, len(wires))
	return all
}

// APDUs of TShark-checked answers: vendor-name and vendor-identifier of
// icsnpp-bacnet bacnet_services.pcap frames 632/634 without their SNET route,
// and a UCS-2 vendor-name "JCI" from a wildcard device instance.
func TestBACnetDeviceIdentityFields(t *testing.T) {
	ack := func(apdu string) []byte { return bacnetTestPacket(0x0a, icsAssetHex(t, "0100"+apdu)) }
	events := icsAssetDatagrams(t, bacnetIPv4UDPPort,
		ack("30930c0c0200001d19793e7518004c6974686f6e6961204c69676874696e672c20496e632e3f"),
		ack("30940c0c0200001d19783e212a3f"),
		ack("30010c0c023fffff19793e750704004a004300493f"),
		ack("30020c0c0080000719793e7504004a43493f"),                                // analog-value, not a device
		ack("30030c0c0200001d19793e7502014a3f"),                                    // IBM DBCS has no code page here
		ack("30040c0c0200001d197929033e7504004a43493f"),                            // array index is not identity
		bacnetTestPacket(0x0b, icsAssetHex(t, "01001000c40080000722040091032105")), // I-Am of a non-device object
	)
	for _, e := range events {
		require.Equal(t, "bacnet", e.Protocol)
		require.Equal(t, "decoded", e.Status)
	}
	require.Equal(t, "Lithonia Lighting, Inc.", events[0].Session["Vendor Name"])
	require.Equal(t, uint32(29), events[0].Session["Object Instance"])
	require.Equal(t, uint32(121), events[0].Session["Property Identifier"])
	require.Equal(t, uint32(42), events[1].Session["Vendor Identifier"])
	require.Equal(t, "JCI", events[2].Session["Vendor Name"])
	require.Equal(t, uint32(0x3fffff), events[2].Session["Object Instance"])
	for _, e := range events[3:] {
		require.NotContains(t, e.Session, "Vendor Name")
		require.NotContains(t, e.Session, "Property Identifier")
		require.NotContains(t, e.Session, "Device Instance")
	}
	// The event's query view carries the same projection.
	fields, err := events[0].Decode()
	require.NoError(t, err)
	require.Equal(t, "Lithonia Lighting, Inc.", fields["session"].(map[string]any)["Vendor Name"])
}

func TestBACnetText(t *testing.T) {
	for _, c := range []struct {
		charset uint8
		in      string
		want    string
		ok      bool
	}{
		{0, "4a4349", "JCI", true},
		{3, "0000004a00000043", "JC", true},
		{4, "004a00e9", "Jé", true},
		{4, "004a00", "", false},
		{5, "4ae9", "Jé", true},
		{1, "4a", "", false},
		{0, "4aff", "", false},
		{3, "0000d83d", "", false},
		{3, "00110000", "", false},
		{3, "8000004a", "", false},
		{4, "d83dde00", "\U0001f600", true},
		{4, "d83d0041", "", false},
		{4, "de00", "", false},
	} {
		got, ok := bacnetText(c.charset, icsAssetHex(t, c.in))
		require.Equal(t, c.ok, ok, c.in)
		if ok {
			require.Equal(t, c.want, got, c.in)
		}
	}
}

func TestBACnetDevicePropertyTypes(t *testing.T) {
	ack := func(property byte, value ...byte) []byte {
		apdu := append([]byte{1, 0, 0x30, 1, 12, 0x0c, 2, 0, 0, 29, 0x19, property, 0x3e}, value...)
		return bacnetTestPacket(0x0a, append(apdu, 0x3f))
	}
	for name, c := range map[string]struct {
		wire []byte
		key  string
		want any
	}{
		"vendor":          {ack(120, 0x22, 0xff, 0xff), "Vendor Identifier", uint32(65535)},
		"vendor-wide":     {ack(120, 0x23, 1, 0, 0), "Vendor Identifier", nil},
		"vendor-64":       {ack(120, 0x25, 8, 1, 0, 0, 0, 0, 0, 0, 42), "Vendor Identifier", nil},
		"vendor-text":     {ack(120, 0x73, 0, '4', '2'), "Vendor Identifier", nil},
		"name":            {ack(77, 0x73, 0, 'P', '1'), "Object Name", "P1"},
		"name-unsigned":   {ack(77, 0x21, 42), "Object Name", nil},
		"name-octets":     {ack(77, 0x62, 'P', '1'), "Object Name", nil},
		"name-not-utf8":   {ack(77, 0x73, 0, 'P', 0xff), "Object Name", nil},
		"i-am":            {bacnetTestPacket(0x0b, []byte{1, 0, 0x10, 0, 0xc4, 2, 0, 0, 29, 0x22, 1, 0xe0, 0x91, 0, 0x21, 42}), "Vendor ID", uint32(42)},
		"i-am-vendor-64":  {bacnetTestPacket(0x0b, []byte{1, 0, 0x10, 0, 0xc4, 2, 0, 0, 29, 0x22, 1, 0xe0, 0x91, 0, 0x25, 5, 1, 0, 0, 0, 42}), "Vendor ID", nil},
		"i-am-max-apdu64": {bacnetTestPacket(0x0b, []byte{1, 0, 0x10, 0, 0xc4, 2, 0, 0, 29, 0x25, 5, 1, 0, 0, 1, 0xe0, 0x91, 0, 0x21, 42}), "Vendor ID", nil},
	} {
		t.Run(name, func(t *testing.T) {
			e := bacnetReplayOne(t, c.wire)
			require.Equal(t, "decoded", e.Status, e.Error)
			require.Equal(t, c.want, e.Session[c.key])
			if c.want == nil {
				require.NotContains(t, e.Session, "Object Instance")
				require.NotContains(t, e.Session, "Device Instance")
			}
		})
	}
}

// 65535 records of 65535 bytes overflow a 32-bit product.
func TestS7SZLRecordCountBounds(t *testing.T) {
	for _, w := range []string{"00110000ffffffff", "001100000002ffff0001", "0011000000000001", "00110000001c0001"} {
		out := map[string]any{}
		require.NotPanics(t, func() { projectS7SZL(out, icsAssetHex(t, w)) })
		require.Len(t, out, 4, w)
	}
}

func TestModbusDeviceIDFirstOnConnection(t *testing.T) {
	request := icsAssetHex(t, "001700000005012b0e0100")
	response := icsAssetHex(t, "00170000003d012b0e018300000300105a65656b204d6f646275732054657374011850726f746f636f6c2050617273696e672069732066756e210207312e322e332e36")
	require.Equal(t, ProbeAccept, probeModbus(request, 64).Verdict)
	require.Equal(t, ProbeAccept, probeModbus(response, 128).Verdict)
	// Other MEI types (13 is CANopen) and reserved read codes are not admitted.
	require.Equal(t, ProbeReject, probeModbus(icsAssetHex(t, "001700000005012b0d0100"), 64).Verdict)
	require.Equal(t, ProbeReject, probeModbus(icsAssetHex(t, "001700000005012b0e0500"), 64).Verdict)

	var all []*ProtocolEvent
	require.NoError(t, ReplayPcap(bytes.NewReader(sessionTestPCAP(t, []sessionStep{{0, request}, {1, response}}, 502, 0, false, false)), WithOnProtocolMessage(func(e *ProtocolEvent) { all = append(all, e) })))
	require.Len(t, all, 2)
	require.Equal(t, "decoded", all[1].Status)
	require.Equal(t, "Zeek Modbus Test", all[1].Session["Vendor Name"])
	require.Equal(t, "request", all[0].Session["Role"])

	bad := func(body string, response bool) error { return modbusDeviceID(nil, icsAssetHex(t, body), response) }
	require.Error(t, bad("0e0100ff", false))
	require.Error(t, bad("0e01830000010003414243ff", true)) // trailing byte
	require.Error(t, bad("0e018300000100054142", true))     // object overruns
	require.Error(t, bad("0e0183010001000141", true))       // more-follows must be 00 or FF
	require.NoError(t, bad("0e0183ff0501050141", true))
}

func TestS7SZLFragments(t *testing.T) {
	param := func(kind byte, ref, last byte) []byte {
		return []byte{0, 1, 0x12, 8, 0x12, kind<<6 | 4, 1, 2, ref, last, 0, 0}
	}
	data := func(payload []byte) []byte {
		return append([]byte{0xff, 9, byte(len(payload) >> 8), byte(len(payload))}, payload...)
	}
	head := []byte{0, 0x1c, 0, 0, 0, 34, 0, 1}
	record := append([]byte{0, 1}, append([]byte("PLC"), make([]byte, 29)...)...)

	s := &binS7{}
	out := map[string]any{}
	s.userdata(1, param(2, 7, 1), data(append(head, record[:10]...)), out, 4096)
	require.Equal(t, false, out["Last Data Unit"])
	require.NotContains(t, out, "PLC Name")
	out = map[string]any{}
	s.userdata(1, param(2, 7, 0), data(record[10:]), out, 4096)
	require.Equal(t, "PLC", out["PLC Name"])
	require.Equal(t, true, out["SZL Reassembled"])
	require.Nil(t, s.szl[1].data)

	// A continuation for another reference starts over; an over-budget one drops state.
	s.userdata(1, param(2, 7, 1), data(append(head, record[:10]...)), map[string]any{}, 4096)
	out = map[string]any{}
	s.userdata(1, param(2, 8, 0), data(record[10:]), out, 4096)
	require.NotContains(t, out, "PLC Name")
	s.userdata(1, param(2, 7, 1), data(append(head, record[:10]...)), map[string]any{}, 4096)
	s.userdata(1, param(2, 7, 0), data(record[10:]), map[string]any{}, 20)
	require.Nil(t, s.szl[1].data)

	// Truncated record lists keep the list header only.
	out = map[string]any{}
	s.userdata(0, param(2, 0, 0), data(append(head, record[:30]...)), out, 4096)
	require.Equal(t, uint16(1), out["SZL Record Count"])
	require.NotContains(t, out, "PLC Name")
}

func TestENIPListIdentityRefusals(t *testing.T) {
	response := icsAssetHex(t, "63003300000000000000000000000000c1debed10000000001000c002d0001000002af120a0101a4000000000000000001000c003a00040330008e4d52000b313735362d454e42542f4103")
	fields := map[string]any{}
	require.NoError(t, projectENIPListIdentity(fields, response[enipHeaderSize:]))
	require.Equal(t, "1756-ENBT/A", fields["Product Name"])

	short := bytes.Clone(response[enipHeaderSize:])
	short[len(short)-1-12] = 40 // product name length overruns the item
	require.Error(t, projectENIPListIdentity(map[string]any{}, short))
	require.Error(t, projectENIPListIdentity(map[string]any{}, append(bytes.Clone(response[enipHeaderSize:]), 0)))
	require.Error(t, projectENIPListIdentity(map[string]any{}, []byte{1, 0, 0x0d, 0, 0, 0}))

	request := response[:enipHeaderSize:enipHeaderSize]
	request = append(bytes.Clone(request[:2]), make([]byte, 22)...)
	require.True(t, enipListIdentityRequest(request))
	request[4] = 1 // a nonzero session handle is not a discovery request
	require.False(t, enipListIdentityRequest(request))

	// UDP on another port pair, or another command, is not ListIdentity.
	events := icsAssetDatagrams(t, 44819, response)
	require.NotEqual(t, "enip", events[0].Protocol)
}
