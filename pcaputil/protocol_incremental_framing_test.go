package pcaputil

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func buildRedisArray(n int) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "*%d\r\n", n)
	for i := 0; i < n; i++ {
		b.WriteString("$1\r\na\r\n")
	}
	return b.Bytes()
}

func buildMemcachedRetrievalExchange(n int) (req, resp []byte) {
	var reqBuf, respBuf bytes.Buffer
	reqBuf.WriteString("get")
	for i := 0; i < n; i++ {
		key := fmt.Sprintf("k%d", i)
		reqBuf.WriteByte(' ')
		reqBuf.WriteString(key)
		fmt.Fprintf(&respBuf, "VALUE %s 0 1\r\nv\r\n", key)
	}
	reqBuf.WriteString("\r\n")
	respBuf.WriteString("END\r\n")
	return reqBuf.Bytes(), respBuf.Bytes()
}

func feedBytesByChunk(t *testing.T, s ProtocolSession, dir int, wire []byte, chunk int) []*ProtocolEvent {
	t.Helper()
	var events []*ProtocolEvent
	ts := time.Unix(1700000000, 0)
	for off := 0; off < len(wire); off += chunk {
		end := min(off+chunk, len(wire))
		r := s.Feed(dir, ts, wire[off:end])
		if r.Err != nil {
			require.Equal(t, ErrNeedMore, r.Err.Kind, "dir=%d off=%d err=%v", dir, off, r.Err)
		}
		events = append(events, r.Events...)
	}
	return events
}

func TestRedisIncrementalFramingAvoidsQuadraticRescan(t *testing.T) {
	measure := func(n int) time.Duration {
		wire := buildRedisArray(n)
		s, err := NewProtocolSession(DefaultParserBudget())
		require.NoError(t, err)
		start := time.Now()
		events := feedBytesByChunk(t, s, 0, wire, 1)
		elapsed := time.Since(start)
		require.Len(t, events, 1)
		require.Equal(t, "redis", events[0].Protocol)
		return elapsed
	}

	small := measure(256)
	large := measure(2048)
	t.Logf("redis byte-by-byte framing: n=256 (%v), n=2048 (%v)", small, large)
	require.Less(t, large, 100*time.Millisecond, "2048-element RESP array byte-by-byte took too long (small=%v large=%v)", small, large)

	// Verify the cursor advances monotonically across partial prefixes without resetting mid-frame.
	wire := buildRedisArray(8)
	var cursor redisFrameCursor
	prevPos := 0
	for i := 1; i < len(wire); i++ {
		n, err := cursor.frameLength(wire[:i], 0, DefaultParserBudget(), nil)
		require.NoError(t, err)
		require.Zero(t, n)
		require.GreaterOrEqual(t, cursor.pos, prevPos)
		prevPos = cursor.pos
	}
	require.Greater(t, prevPos, 0)
	n, err := cursor.frameLength(wire, 0, DefaultParserBudget(), nil)
	require.NoError(t, err)
	require.Equal(t, len(wire), n)
	require.False(t, cursor.active)
}

func TestMemcachedIncrementalFramingAvoidsQuadraticRescan(t *testing.T) {
	measureAllocs := func(n int) (float64, time.Duration) {
		req, resp := buildMemcachedRetrievalExchange(n)
		var elapsed time.Duration
		allocs := testing.AllocsPerRun(1, func() {
			s, err := NewProtocolSessionWithOptions(DefaultParserBudget(), WithSessionTransport("tcp"))
			require.NoError(t, err)
			ts := time.Unix(1700000000, 0)
			// Establish Memcached text session within the default 64-byte probe window.
			require.Nil(t, s.Feed(0, ts, []byte("get init\r\n")).Err)
			require.Nil(t, s.Feed(1, ts, []byte("END\r\n")).Err)
			r := s.Feed(0, ts, req)
			require.Nil(t, r.Err)
			require.Len(t, r.Events, 1)
			start := time.Now()
			events := feedBytesByChunk(t, s, 1, resp, 1)
			elapsed = time.Since(start)
			require.Len(t, events, 1)
			require.Equal(t, "memcached", events[0].Protocol)
		})
		return allocs, elapsed
	}

	a128, d128 := measureAllocs(128)
	a256, d256 := measureAllocs(256)
	t.Logf("memcached byte-by-byte framing: n=128 (allocs=%.0f dur=%v), n=256 (allocs=%.0f dur=%v)", a128, d128, a256, d256)
	require.Less(t, a256, a128*2.6, "memcached framing allocations scaled superlinearly: n=128=%.0f n=256=%.0f", a128, a256)

	measureOnce := func(n int) time.Duration {
		req, resp := buildMemcachedRetrievalExchange(n)
		s, err := NewProtocolSessionWithOptions(DefaultParserBudget(), WithSessionTransport("tcp"))
		require.NoError(t, err)
		ts := time.Unix(1700000000, 0)
		require.Nil(t, s.Feed(0, ts, []byte("get init\r\n")).Err)
		require.Nil(t, s.Feed(1, ts, []byte("END\r\n")).Err)
		r := s.Feed(0, ts, req)
		require.Nil(t, r.Err)
		require.Len(t, r.Events, 1)
		start := time.Now()
		events := feedBytesByChunk(t, s, 1, resp, 1)
		elapsed := time.Since(start)
		require.Len(t, events, 1)
		require.Equal(t, "memcached", events[0].Protocol)
		return elapsed
	}
	measureMedian := func(n int) time.Duration {
		samples := make([]time.Duration, 3)
		for i := range samples {
			samples[i] = measureOnce(n)
		}
		slices.Sort(samples)
		return samples[len(samples)/2]
	}

	_ = measureOnce(256) // warm up allocator/cache before measuring scaling
	d1024 := measureMedian(1024)
	d4096 := measureMedian(4096)
	ratio := float64(d4096) / float64(max(d1024, time.Nanosecond))
	t.Logf("memcached byte-by-byte scaling: n=1024 (%v), n=4096 (%v), ratio=%.2fx", d1024, d4096, ratio)
	require.Less(t, ratio, 7.0, "memcached byte-by-byte CPU scaled superlinearly (n=1024=%v n=4096=%v ratio=%.2fx)", d1024, d4096, ratio)
}

func TestMemcachedSessionBytesIncrementalParity(t *testing.T) {
	exactBytes := func(s *binMemcached) int64 {
		if s.closed {
			return 0
		}
		n := int64(256 + cap(s.text)*80 + cap(s.binary)*80)
		for _, p := range s.text {
			n += int64(cap(p.keys) * 16)
			for _, k := range p.keys {
				n += int64(len(k))
			}
		}
		for _, p := range s.binary {
			n += int64(cap(p.request.key))
		}
		return n
	}

	t.Run("text", func(t *testing.T) {
		s := newBinMemcached(0, "text-get-set", 16, nil)
		require.Equal(t, exactBytes(s), s.sessionBytes())

		_, err := s.consume(0, []byte("get alpha beta gamma\r\n"))
		require.NoError(t, err)
		require.Equal(t, exactBytes(s), s.sessionBytes())

		_, err = s.consume(0, []byte("set delta 0 0 2\r\nok\r\n"))
		require.NoError(t, err)
		require.Equal(t, exactBytes(s), s.sessionBytes())

		_, err = s.consume(1, []byte("END\r\n"))
		require.NoError(t, err)
		require.Equal(t, exactBytes(s), s.sessionBytes())

		_, err = s.consume(1, []byte("STORED\r\n"))
		require.NoError(t, err)
		require.Equal(t, exactBytes(s), s.sessionBytes())

		s.close()
		require.Equal(t, int64(0), s.sessionBytes())
	})

	t.Run("binary", func(t *testing.T) {
		s := newBinMemcached(0, "binary-get-set", 16, nil)
		require.Equal(t, exactBytes(s), s.sessionBytes())

		req1 := memcachedBinaryTest(0x80, 0, 0, 1, nil, []byte("key-one"), nil)
		req2 := memcachedBinaryTest(0x80, 0, 0, 2, nil, []byte("key-two-longer"), nil)
		_, err := s.consume(0, req1)
		require.NoError(t, err)
		require.Equal(t, exactBytes(s), s.sessionBytes())

		_, err = s.consume(0, req2)
		require.NoError(t, err)
		require.Equal(t, exactBytes(s), s.sessionBytes())

		resp2 := memcachedBinaryTest(0x81, 0, 0, 2, []byte{0, 0, 0, 0}, nil, []byte("v2"))
		_, err = s.consume(1, resp2)
		require.NoError(t, err)
		require.Equal(t, exactBytes(s), s.sessionBytes())

		resp1 := memcachedBinaryTest(0x81, 0, 0, 1, []byte{0, 0, 0, 0}, nil, []byte("v1"))
		_, err = s.consume(1, resp1)
		require.NoError(t, err)
		require.Equal(t, exactBytes(s), s.sessionBytes())

		s.close()
		require.Equal(t, int64(0), s.sessionBytes())
	})
}

func TestRedisIncrementalFramingParityAndEdgeCases(t *testing.T) {
	req1 := []byte("*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$5\r\nvalue\r\n")
	req2 := []byte("*2\r\n*0\r\n$-1\r\n*1\r\n*-1\r\n")
	resp1 := []byte("+OK\r\n")
	resp2 := []byte("%2\r\n+a\r\n=15\r\ntxt:Some string\r\n+b\r\n~2\r\n:42\r\n#t\r\n")
	resp3 := []byte("|1\r\n+ttl\r\n:3600\r\n!5\r\nERR x\r\n")

	for _, chunk := range []int{1, 2, 3, 7, 1024} {
		t.Run(fmt.Sprintf("chunk-%d", chunk), func(t *testing.T) {
			s, err := NewProtocolSession(DefaultParserBudget())
			require.NoError(t, err)

			maxLen := max(len(req1), len(resp1))
			var ev0, ev1 []*ProtocolEvent
			ts := time.Unix(1700000000, 0)
			for off := 0; off < maxLen; off += chunk {
				if off < len(req1) {
					r := s.Feed(0, ts, req1[off:min(off+chunk, len(req1))])
					if r.Err != nil {
						require.Equal(t, ErrNeedMore, r.Err.Kind)
					}
					ev0 = append(ev0, r.Events...)
				}
				if off < len(resp1) {
					r := s.Feed(1, ts, resp1[off:min(off+chunk, len(resp1))])
					if r.Err != nil {
						require.Equal(t, ErrNeedMore, r.Err.Kind)
					}
					ev1 = append(ev1, r.Events...)
				}
			}
			require.Len(t, ev0, 1)
			require.Len(t, ev1, 1)

			ev0 = append(ev0, feedBytesByChunk(t, s, 0, req2, chunk)...)
			require.Len(t, ev0, 3)

			ev1 = append(ev1, feedBytesByChunk(t, s, 1, resp2, chunk)...)
			require.Len(t, ev1, 2)

			ev1 = append(ev1, feedBytesByChunk(t, s, 1, resp3, chunk)...)
			require.Len(t, ev1, 4)
		})
	}

	t.Run("recursion-limit-boundary", func(t *testing.T) {
		budget := DefaultParserBudget()
		budget.MaxRecursionDepth = 2
		s, err := NewProtocolSession(budget)
		require.NoError(t, err)
		events := feedBytesByChunk(t, s, 0, []byte("*1\r\n*0\r\n"), 1)
		require.Len(t, events, 1)

		s2, err := NewProtocolSession(budget)
		require.NoError(t, err)
		var gotErr *ProtocolError
		for _, b := range []byte("*1\r\n*1\r\n") {
			r := s2.Feed(0, time.Unix(1700000000, 0), []byte{b})
			if r.Err != nil && r.Err.Kind != ErrNeedMore {
				gotErr = r.Err
				break
			}
		}
		require.NotNil(t, gotErr)
		require.Equal(t, ErrResourceExceeded, gotErr.Kind)
	})

	t.Run("malformed-incremental-prefixes", func(t *testing.T) {
		badWires := []string{
			"*1\r\n:123\rx\r\n",
			"*1\r\n:+-\r\n",
			"*1\r\n$\ra\r\n",
			"*1\r\n$2\r\nabXX",
			"*1\r\n=3\r\nabc\r\n",
			"*1\r\n=5\r\nabcde\r\n",
		}
		for _, wire := range badWires {
			s, err := NewProtocolSession(DefaultParserBudget())
			require.NoError(t, err)
			var gotErr *ProtocolError
			for _, b := range []byte(wire) {
				r := s.Feed(0, time.Unix(1700000000, 0), []byte{b})
				if r.Err != nil && r.Err.Kind != ErrNeedMore {
					gotErr = r.Err
					break
				}
			}
			require.NotNil(t, gotErr, "wire=%q", wire)
		}
	})
}

func TestMemcachedIncrementalFramingParityAndEdgeCases(t *testing.T) {
	req, resp := buildMemcachedRetrievalExchange(16)
	for _, chunk := range []int{1, 3, 7, 1024} {
		t.Run(fmt.Sprintf("chunk-%d", chunk), func(t *testing.T) {
			s, err := NewProtocolSessionWithOptions(DefaultParserBudget(), WithSessionTransport("tcp"))
			require.NoError(t, err)
			ts := time.Unix(1700000000, 0)
			require.Nil(t, s.Feed(0, ts, []byte("get init\r\n")).Err)
			require.Nil(t, s.Feed(1, ts, []byte("END\r\n")).Err)
			ev0 := feedBytesByChunk(t, s, 0, req, chunk)
			require.Len(t, ev0, 1)
			ev1 := feedBytesByChunk(t, s, 1, resp, chunk)
			require.Len(t, ev1, 1)
			fields, err := ev1[0].GetFields()
			require.NoError(t, err)
			require.Equal(t, 16, fields["Value Count"])
		})
	}

	t.Run("malformed-incremental", func(t *testing.T) {
		badCases := []string{
			"VALUE k 0 1\r\naXXEND\r\n",
			"VALUE k 0 0\r\n\r\nSTORED\r\n",
			"VALUE k 0 0\r\n\r\nset x 0 0 0\r\n\r\n",
		}
		for _, wire := range badCases {
			s, err := NewProtocolSessionWithOptions(DefaultParserBudget(), WithSessionTransport("tcp"))
			require.NoError(t, err)
			require.Nil(t, s.Feed(0, time.Unix(1700000000, 0), []byte("get k\r\n")).Err)
			var gotErr *ProtocolError
			for _, b := range []byte(wire) {
				r := s.Feed(1, time.Unix(1700000000, 0), []byte{b})
				if r.Err != nil && r.Err.Kind != ErrNeedMore {
					gotErr = r.Err
					break
				}
			}
			require.NotNil(t, gotErr, "wire=%q", wire)
		}

		budget := DefaultParserBudget()
		budget.MaxCollectionElements = 2
		s, err := NewProtocolSessionWithOptions(budget, WithSessionTransport("tcp"))
		require.NoError(t, err)
		require.Nil(t, s.Feed(0, time.Unix(1700000000, 0), []byte("get k\r\n")).Err)
		wire := strings.Repeat("VALUE k 0 0\r\n\r\n", 3) + "END\r\n"
		var gotErr *ProtocolError
		for _, b := range []byte(wire) {
			r := s.Feed(1, time.Unix(1700000000, 0), []byte{b})
			if r.Err != nil && r.Err.Kind != ErrNeedMore {
				gotErr = r.Err
				break
			}
		}
		require.NotNil(t, gotErr)
		require.Equal(t, ErrResourceExceeded, gotErr.Kind)
	})
}
