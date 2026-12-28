package pcaputil

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHTTP3DuplicateCriticalStreamStaysQuarantined(t *testing.T) {
	for _, dir := range []int{0, 1} {
		for _, tc := range []struct {
			name          string
			first, second []byte
			next          []byte
		}{
			{"control", h3ControlSETTINGS(1, 100, 7, 2), []byte{0}, h3ControlSETTINGS(1, 10, 7, 0)[1:]},
			{"encoder", []byte{2}, []byte{2}, []byte{0x3f, 0x21, 0x41, 'x', 1, 'y'}},
			{"decoder", []byte{3}, []byte{3}, []byte{0x80}},
		} {
			t.Run(fmt.Sprintf("%s/dir%d", tc.name, dir), func(t *testing.T) {
				q := &binQUIC{native: true, byteLimit: 65536, alpn: "h3"}
				base := uint64(2 + dir)
				if tc.name == "encoder" {
					// The peer's SETTINGS make encoder instructions decodable.
					_, err := qpackRecoveryStream(t, q, 1, 1-dir, uint64(3-dir), 0, h3ControlSETTINGS(1, 100))
					require.NoError(t, err)
				}
				_, err := qpackRecoveryStream(t, q, 2, dir, base, 0, tc.first)
				require.NoError(t, err)
				_, err = qpackRecoveryStream(t, q, 3, dir, base+4, 0, tc.second)
				require.ErrorContains(t, err, "duplicate")
				capacity, blocked := q.qpack.maxCap, q.qpack.maxBlocked
				inserted := q.qpack.table[dir].insertCount

				// Later bytes of the refused stream are reported, not applied,
				// and do not prevent another stream in the packet from decoding.
				off := uint64(len(tc.second))
				for pdu := uint64(4); pdu < 6; pdu++ {
					refused := map[string]any{"Frame Type": "STREAM", "Stream ID": base + 4, "Offset": off, "Stream Data": tc.next, "FIN": false}
					frames := []map[string]any{refused}
					request := map[string]any{"Frame Type": "STREAM", "Stream ID": (pdu - 4) * 4, "Offset": uint64(0), "Stream Data": h3RequestHeaders(), "FIN": false}
					if dir == 0 {
						frames = append(frames, request)
					}
					q.eventID = pdu
					err = q.applyFrames(dir, quicSpaceApplication, frames, map[string]any{}, 128)
					require.ErrorContains(t, err, "duplicate")
					require.True(t, isRecoverableH3ObservationError(err))
					require.NotContains(t, refused, "HTTP3 Frames")
					require.NotContains(t, refused, "QPACK Instructions")
					if dir == 0 {
						require.Len(t, request["HTTP3 Frames"], 1)
					}
					off += uint64(len(tc.next))
				}
				require.Equal(t, capacity, q.qpack.maxCap)
				require.Equal(t, blocked, q.qpack.maxBlocked)
				require.Equal(t, inserted, q.qpack.table[dir].insertCount)
				require.Empty(t, q.streams[base+4].h3.buf[dir])

				// The accepted stream of the same type keeps working.
				if tc.name == "encoder" {
					_, err = qpackRecoveryStream(t, q, 7, dir, base, 1, tc.next)
					require.NoError(t, err)
					require.Equal(t, inserted+1, q.qpack.table[dir].insertCount)
				}
			})
		}
	}
}
