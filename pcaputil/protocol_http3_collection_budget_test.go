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

// A section that is rejected after decoding some field lines still spends them.
func TestHTTP3RejectedSectionsSpendElementBudget(t *testing.T) {
	const limit, streams = 64, 8
	// Base is 2^63, so the post-Base index overflows after the valid field lines.
	rejected := func(required byte, fields int) []byte {
		encoded := required
		if required > 0 {
			encoded++
		}
		block := append([]byte{encoded}, qpackArithmeticInteger(1<<63-uint64(required), 7, 0)...)
		block = append(block, bytes.Repeat([]byte{0xc1}, fields)...)
		return h3Frame(1, append(block, qpackArithmeticInteger(1<<63, 4, 0x10)...))
	}
	for _, tt := range []struct {
		name   string
		fields int
		ok     bool
	}{
		{"within limit", limit/streams - 1, true},
		{"over limit", limit / streams, false},
	} {
		check := func(t *testing.T, q *binQUIC, e *ProtocolEvent) {
			if tt.ok {
				require.Equal(t, "malformed", e.Status, e.Error)
				require.Equal(t, limit, q.h3Items)
				return
			}
			require.Equal(t, string(ErrResourceExceeded), e.ExpertCode, e.Error)
		}
		t.Run("one packet/"+tt.name, func(t *testing.T) {
			q, key := quicConformanceContext(t, quicVersion1, quicAEADAES128GCM)
			n := n09QPACKOwner(t, q)
			n.a.budget.MaxCollectionElements = limit
			var plain []byte
			for i := range streams {
				plain = append(plain, quicStreamFrame(uint64(i*4), 0, false, rejected(0, tt.fields))...)
			}
			check(t, q, n.dispatch(t, 0, 10, quicConformancePacket(t, key, "1-RTT", 1, 0, plain)))
		})
		t.Run("resumed streams/"+tt.name, func(t *testing.T) {
			q, key := quicConformanceContext(t, quicVersion1, quicAEADAES128GCM)
			n := n09QPACKOwner(t, q)
			n.a.budget.MaxCollectionElements = limit
			capacity, encoder, _ := n09QPACKFixture(0)
			require.Equal(t, "decoded", n.send(t, 1, 10, 1, "1-RTT", key, 3, 0, h3ControlSETTINGS(1, capacity)).Status)
			for i := range streams {
				// Required Insert Count is two, so the section waits for the encoder.
				n.send(t, 0, uint64(11+i), uint64(2+i), "1-RTT", key, uint64(i*4), 0, rejected(2, tt.fields))
				require.True(t, q.streams[uint64(i*4)].h3.blocked[0])
			}
			check(t, q, n.send(t, 0, 30, 30, "1-RTT", key, 6, 0, h3EncoderStream(encoder)))
		})
	}
}

func TestHTTP3UnidirectionalStreamsHonorElementBudget(t *testing.T) {
	const limit = 8
	fields := bytes.Repeat([]byte{0xc1}, limit)
	var pairs []uint64
	for i := range limit + 1 {
		pairs = append(pairs, uint64(0x21+i), 0)
	}
	for name, frame := range map[string][]byte{
		"field lines": h3Frame(1, append(append([]byte{0, 0}, fields...), 0xc1)),
		"settings":    h3ControlSETTINGS(pairs...)[1:],
	} {
		for kind, streamType := range map[string]byte{"push": 1, "unknown": 0x21} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				q := &binQUIC{}
				err := q.feedHTTP3(0, 2, 0, append([]byte{streamType}, frame...), false, limit, map[string]any{}, map[string]any{})
				var typed *ProtocolError
				require.ErrorAs(t, err, &typed)
				require.Equal(t, ErrResourceExceeded, typed.Kind)
			})
		}
	}
	// A section that waits for encoder context is still decoded later.
	t.Run("section waits for context", func(t *testing.T) {
		q := &binQUIC{}
		capacity, encoder, field := n09QPACKFixture(0)
		data := append([]byte{1}, h3Frame(1, field)...)
		feed := func(dir int, sid, off uint64, data []byte) map[string]any {
			info := map[string]any{}
			require.NoError(t, q.feedHTTP3(dir, sid, off, data, false, limit, map[string]any{}, info))
			return info
		}
		require.NotContains(t, feed(0, 2, 0, data), "Headers")
		feed(1, 3, 0, h3ControlSETTINGS(1, capacity))
		require.NotContains(t, feed(0, 2, uint64(len(data)), nil), "Headers")
		feed(0, 6, 0, h3EncoderStream(encoder))
		require.Contains(t, feed(0, 2, uint64(len(data)), nil), "Headers")
	})
	t.Run("rejected frame is decoded once", func(t *testing.T) {
		q := &binQUIC{}
		data := append([]byte{1}, h3Frame(1, append(append([]byte{0, 0}, fields[1:]...), 0x80))...)
		require.NoError(t, q.feedHTTP3(0, 2, 0, data, false, limit, map[string]any{}, map[string]any{}))
		require.Equal(t, limit, q.h3Items)
		q.h3Items = 0
		require.NoError(t, q.feedHTTP3(0, 2, uint64(len(data)), []byte{0}, false, limit, map[string]any{}, map[string]any{}))
		require.Zero(t, q.h3Items)
	})
}
