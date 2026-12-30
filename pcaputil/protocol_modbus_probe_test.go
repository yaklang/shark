package pcaputil

import (
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestModbusProbeRequiresValidatedFunction(t *testing.T) {
	// File records (FC 20/21) have a name but no validated layout.
	known := []int{1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 15, 16, 17, 22, 23, 24, 43}
	for fc := 0; fc < 128; fc++ {
		validated := slices.Contains(known, fc)
		want := ProbeReject
		if validated {
			want = ProbeAccept
		}
		require.Equal(t, want, probeModbus(mbap(1, 1, byte(fc)|0x80, []byte{2}), 64).Verdict, "exception FC %d", fc)
		if !validated {
			for n := 0; n < 80; n++ {
				require.Equal(t, ProbeReject, probeModbus(mbap(1, 1, byte(fc), make([]byte, n)), 64).Verdict, "FC %d with %d bytes", fc, n)
			}
		}
	}
}

// Every message is longer than the 64-byte preview, so its MBAP length can
// only be checked against the counts in its header.
func TestModbusProbeBeyondPreview(t *testing.T) {
	data := func(header []byte, n int) []byte { return append(header, make([]byte, n)...) }
	for name, c := range map[string]struct {
		wire []byte
		want ProbeVerdict
	}{
		"read-response":       {mbap(1, 1, 3, data([]byte{100}, 100)), ProbeAccept},
		"write-registers":     {mbap(1, 1, 16, data([]byte{0, 0, 0, 50, 100}, 100)), ProbeAccept},
		"event-log":           {mbap(1, 1, 12, data([]byte{70}, 70)), ProbeAccept},
		"server-id":           {mbap(1, 1, 17, data([]byte{90}, 90)), ProbeAccept},
		"read-write-request":  {mbap(1, 1, 23, data([]byte{0, 0, 0, 1, 0, 0, 0, 50, 100}, 100)), ProbeAccept},
		"read-write-response": {mbap(1, 1, 23, data([]byte{100}, 100)), ProbeAccept},
		"fifo-response":       {mbap(1, 1, 24, data([]byte{0, 64, 0, 31}, 62)), ProbeAccept},

		"status-length":        {mbap(1, 1, 7, make([]byte, 78)), ProbeReject},
		"counter-length":       {mbap(1, 1, 11, make([]byte, 78)), ProbeReject},
		"mask-length":          {mbap(1, 1, 22, make([]byte, 78)), ProbeReject},
		"event-log-count":      {mbap(1, 1, 12, data([]byte{69}, 70)), ProbeReject},
		"event-log-length":     {mbap(1, 1, 12, data([]byte{90}, 90)), ProbeReject},
		"server-id-count":      {mbap(1, 1, 17, data([]byte{91}, 90)), ProbeReject},
		"read-write-count":     {mbap(1, 1, 23, data([]byte{0, 0, 0, 1, 0, 0, 0, 49, 100}, 100)), ProbeReject},
		"read-write-quantity":  {mbap(1, 1, 23, data([]byte{0, 0, 0, 126, 0, 0, 0, 50, 100}, 100)), ProbeReject},
		"fifo-count":           {mbap(1, 1, 24, data([]byte{0, 64, 0, 30}, 62)), ProbeReject},
		"write-coils-quantity": {mbap(1, 1, 15, data([]byte{0, 0, 0, 50, 100}, 100)), ProbeReject},
		// Nothing in these headers states the length.
		"diagnostic-loopback": {mbap(1, 1, 8, make([]byte, 80)), ProbeReject},
		"device-id-objects":   {mbap(1, 1, 43, data([]byte{14, 1, 1, 0, 0, 1, 0, 80}, 80)), ProbeReject},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, c.want, probeModbus(c.wire[:64], 64).Verdict)
			// A shorter prefix may wait, but never decides differently.
			for n := 8; n < 64; n++ {
				if got := probeModbus(c.wire[:n], 64).Verdict; got != ProbeNeedMore {
					require.Equal(t, c.want, got, "%d bytes", n)
				}
			}
		})
	}
}

func TestModbusUnknownFunctionDoesNotOpenStream(t *testing.T) {
	for _, first := range [][]byte{
		mbap(1, 1, 65, []byte{1, 2}),
		mbap(1, 1, 20, []byte{7, 6, 0, 4, 0, 1, 0, 2}),
		mbap(1, 1, 7, make([]byte, 78)),
		{0, 1, 0, 0, 0, 2, 0, 0x20}, // DLMS Wrapper header
	} {
		s, err := NewProtocolSessionWithOptions(DefaultParserBudget(), WithSessionTransport("tcp"))
		require.NoError(t, err)
		require.NotEqual(t, "modbus", s.Feed(0, time.Unix(1, 0), first).State, "%x", first)
		s.Close("done")
	}
}
