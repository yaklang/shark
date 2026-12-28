package pcaputil

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHTTP3CollectionsHonorElementBudget(t *testing.T) {
	const limit = 8
	// Every field line is the one-byte static reference ":path: /".
	section := func(fields int) []byte {
		return h3Frame(1, append([]byte{0, 0}, bytes.Repeat([]byte{0xc1}, fields)...))
	}
	settings := func(entries int) []byte {
		var pairs []uint64
		for i := range entries {
			pairs = append(pairs, uint64(0x21+i), 0)
		}
		return h3ControlSETTINGS(pairs...)
	}
	for _, tt := range []struct {
		name   string
		stream uint64
		data   []byte
		ok     bool
	}{
		{"field lines at limit", 0, section(limit), true},
		{"field lines over limit", 0, section(limit + 1), false},
		{"field lines across frames at limit", 0, append(section(limit-1), section(1)...), true},
		{"field lines across frames over limit", 0, append(section(limit), section(1)...), false},
		{"settings at limit", 2, settings(limit), true},
		{"settings over limit", 2, settings(limit + 1), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			budget := DefaultParserBudget()
			budget.MaxCollectionElements = limit
			s, err := NewDecryptedQUICSession(budget, "synthetic algorithm fixture; not wire evidence")
			require.NoError(t, err)
			defer s.Close("test")
			dcid, scid, ts := quicTestDCID(), quicTestSCID(), time.Unix(1, 0)
			require.Nil(t, s.Feed(0, ts, quicLongPacket(0, 1, dcid, nil, nil, 0, quicCryptoFrame(0, []byte("CHLO")))).Err)
			// The budget covers one packet, so an earlier full packet does not count.
			require.Nil(t, s.Feed(0, ts, quicLongPacket(1, 1, dcid, scid, nil, 0, quicStreamFrame(4, 0, false, section(limit)))).Err)
			r := s.Feed(0, ts, quicLongPacket(1, 1, dcid, scid, nil, 1, quicStreamFrame(tt.stream, 0, false, tt.data)))
			if tt.ok {
				require.Nil(t, r.Err, "%v", r.Err)
				require.Equal(t, "http3", r.Events[0].Protocol)
				return
			}
			require.NotNil(t, r.Err)
			require.Equal(t, ErrResourceExceeded, r.Err.Kind)
		})
	}
}
