package pcaputil

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestModbusDataFields(t *testing.T) {
	s := &binModbus{}
	// Write Multiple Registers: address 0x0010, two registers 0x000a and 0x0102.
	out, err := s.consume(0, []byte{0, 7, 0, 0, 0, 11, 1, 16, 0, 0x10, 0, 2, 4, 0, 0x0a, 1, 2})
	require.NoError(t, err)
	require.Equal(t, 16, out["Address"])
	require.Equal(t, 2, out["Quantity"])
	require.Equal(t, 4, out["Byte Count"])
	require.Equal(t, []int{10, 258}, out["Register Values"])

	out, err = s.consume(1, []byte{0, 7, 0, 0, 0, 6, 1, 16, 0, 0x10, 0, 2})
	require.NoError(t, err)
	require.Equal(t, "response", out["Role"])
	require.Equal(t, 16, out["Address"])
	require.Equal(t, 2, out["Quantity"])
	require.NotContains(t, out, "Register Values")
	require.NotContains(t, out, "Byte Count")

	// Write Multiple Coils carries a byte count but no register values.
	out, err = s.consume(0, []byte{0, 9, 0, 0, 0, 9, 1, 15, 0, 0, 0, 9, 2, 0xff, 1})
	require.NoError(t, err)
	require.Equal(t, 2, out["Byte Count"])
	require.NotContains(t, out, "Register Values")

	// Read Coils keeps the bitmap in Function Data.
	_, err = s.consume(0, []byte{0, 8, 0, 0, 0, 6, 1, 1, 0, 0, 0, 9})
	require.NoError(t, err)
	out, err = s.consume(1, []byte{0, 8, 0, 0, 0, 5, 1, 1, 2, 0xff, 1})
	require.NoError(t, err)
	require.Equal(t, 2, out["Byte Count"])
	require.NotContains(t, out, "Register Values")
}

func TestModbusUnsupportedFrameBoundaries(t *testing.T) {
	// A private function can contain what looks like another MBAP header.
	opaque := mbap(99, 1, 7, nil)
	steps := []sessionStep{
		{0, mbap(9, 1, 7, nil)},
		{1, mbap(9, 1, 7, []byte{0})},
		{0, append(mbap(1, 1, 65, opaque), mbap(2, 1, 7, nil)...)},
		{1, append(mbap(1, 1, 65, []byte{1}), mbap(2, 1, 7, []byte{0x40})...)},
		{0, mbap(3, 1, 65, nil)},
		{1, mbap(3, 1, 0xc1, []byte{1})},
		{0, mbap(4, 1, 3, []byte{0, 0, 0, 1})},
		{1, mbap(4, 1, 3, []byte{2, 0, 9})},
	}
	for _, chunk := range []int{0, 1, 7} {
		for _, deferred := range []bool{false, true} {
			events, _ := sessionTestFlow(t, "modbus", steps, chunk, deferred)
			require.Len(t, events, 10, "chunk=%d", chunk)
			assertSessionEvents(t, events, "modbus", deferred)
			events = events[2:] // the exchange that identifies the stream
			for _, i := range []int{0, 2, 4} {
				require.Equal(t, "unsupported-function", events[i].Session["Semantic Status"])
				require.Equal(t, 65, events[i].Session["Function Code"])
			}
			require.Equal(t, 0x40, events[3].Session["Exception Status"])
			require.NotContains(t, events[3].Session, "Exception")
			require.Equal(t, 0xc1, events[5].Session["Function Code"])
			require.Equal(t, true, events[5].Session["Exception"])
			require.Equal(t, 1, events[5].Session["Exception Code"])
			require.Equal(t, "FC 65", events[5].Session["In Reply To"])
			require.Equal(t, []int{9}, events[7].Session["Register Values"])
		}
	}
}

func TestModbusMalformedStillStops(t *testing.T) {
	for _, bad := range [][]byte{
		{0, 2, 0, 1, 0, 2, 1, 65},
		{0, 2, 0, 0, 0, 1, 1},
		{0, 2, 0, 0, 0, 255, 1, 65},
		mbap(2, 1, 7, []byte{0}),
		mbap(2, 1, 3, nil),
	} {
		steps := []sessionStep{
			{0, mbap(1, 1, 7, nil)},
			{1, mbap(1, 1, 7, []byte{0})},
			{0, append(bad, mbap(3, 1, 7, nil)...)},
		}
		events, _ := sessionTestFlow(t, "modbus", steps, 0, false)
		require.GreaterOrEqual(t, len(events), 3, "%x", bad)
		require.Equal(t, "decoded", events[1].Status)
		require.Equal(t, "malformed", events[2].Status)
		for _, e := range events[3:] {
			require.Equal(t, "context-required", e.Status)
		}
	}
}

func TestModbusDiagnosticAndFIFOFields(t *testing.T) {
	// Values cross-checked with TShark 4.4.19 on synthetic exchanges.
	for _, tc := range []struct {
		fc             byte
		request, reply []byte
		fields         map[string]any
	}{
		{8, []byte{0, 0, 0, 1, 0, 2}, []byte{0, 0, 0, 1, 0, 2}, map[string]any{"Diagnostic Code": 0, "Diagnostic Data": []byte{0, 1, 0, 2}}},
		{11, nil, []byte{0xff, 0xff, 1, 2}, map[string]any{"Status": 65535, "Event Count": 258}},
		{12, nil, []byte{8, 0, 0, 0, 4, 0, 5, 0, 0x80}, map[string]any{"Status": 0, "Byte Count": 8, "Event Count": 4, "Message Count": 5, "Events": []byte{0, 0x80}}},
		{24, []byte{0, 10}, []byte{0, 6, 0, 2, 0, 10, 1, 2}, map[string]any{"Byte Count": 6, "FIFO Count": 2, "Register Values": []int{10, 258}}},
	} {
		s := &binModbus{}
		request := mbap(1, 1, tc.fc, tc.request)
		require.Equal(t, ProbeAccept, probeModbus(request, 64).Verdict)
		_, err := s.consume(0, request)
		require.NoError(t, err)
		reply, err := s.consume(1, mbap(1, 1, tc.fc, tc.reply))
		require.NoError(t, err)
		require.Subset(t, reply, tc.fields)
		require.Empty(t, s.pending)
	}
}

func TestModbusInvalidFunctionData(t *testing.T) {
	for _, tc := range []struct {
		fc                byte
		request, badReply []byte
	}{
		{7, nil, nil},
		{8, []byte{0, 2, 0, 0}, []byte{0, 1, 0, 0}},
		{11, nil, []byte{0, 1}},
		{12, nil, []byte{7, 0, 0, 0, 1, 0, 2}},
		{17, nil, []byte{3, 0, 1}},
		{22, []byte{0, 10, 0, 0, 0, 0}, []byte{0, 10, 0, 0, 0, 1}},
		{23, []byte{0, 1, 0, 2, 0, 2, 0, 1, 2, 0, 1}, []byte{2, 0, 1}},
		{24, []byte{0, 1}, []byte{0, 2, 0, 1}},
	} {
		s := &binModbus{}
		_, err := s.consume(0, mbap(1, 1, tc.fc, tc.request))
		require.NoError(t, err)
		_, err = s.consume(1, mbap(1, 1, tc.fc, tc.badReply))
		require.Error(t, err, "FC %d", tc.fc)
		require.Len(t, s.pending, 1)
		out, err := s.consume(1, mbap(1, 1, tc.fc|0x80, []byte{2}))
		require.NoError(t, err)
		require.Equal(t, 2, out["Exception Code"])
		require.Empty(t, s.pending)
	}
	for _, pdu := range [][]byte{
		{8, 0, 1, 0}, {22, 0, 1, 0, 2}, {23, 0, 1, 0, 0, 0, 2, 0, 1, 2, 0, 1},
		{23, 0, 1, 0, 1, 0, 2, 0, 2, 2, 0, 1}, {24, 1}, {0xc1}, {0xc1, 1, 2},
	} {
		require.Error(t, parseModbusPDU(nil, pdu, false), "%x", pdu)
	}
}
