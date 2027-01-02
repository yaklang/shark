package reassembly

import (
	"sort"
	"sync"
	"time"
)

const (
	// Message ends are resolved by a bufio.Reader of the default size, so they
	// trail the stream's read count by at most its buffer.
	streamTimestampLookback = 4096
	// Ring sizes are powers of two.
	maxStreamTimestamps    = 16 << 10
	streamTimestampsShrink = 256 // a ring this small is never shrunk
)

type streamTimestamp struct {
	end  uint64
	time time.Time
}

// Readers run concurrently with capture. Store byte offsets rather than
// payloads, and find message completion timestamps in O(log n). A bounded ring
// owns the ordered segments so retired slots are zeroed immediately.
type streamTimestamps struct {
	mu         sync.RWMutex
	ring       []streamTimestamp
	head, n    int
	droppedEnd uint64 // offsets up to here no longer have a time
}

func (s *streamTimestamps) item(i int) *streamTimestamp {
	return &s.ring[(s.head+i)&(len(s.ring)-1)]
}

// add records size bytes captured at ts. consumed is the number of stream bytes
// already read; offsets no reader can ask about any more are dropped.
func (s *streamTimestamps) add(size int, ts time.Time, consumed int) {
	if size <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop(consumed)
	end := uint64(size)
	if s.n > 0 {
		last := s.item(s.n - 1)
		if last.time.Equal(ts) {
			last.end += end
			return
		}
		end += last.end
	}
	if s.n == maxStreamTimestamps {
		s.thin()
	}
	if s.n == len(s.ring) {
		s.resize(max(1, 2*len(s.ring)))
	}
	s.n++
	*s.item(s.n - 1) = streamTimestamp{end: end, time: ts}
}

// drop releases entries that end before the lookback window. The last entry
// stays: it carries the stream offset. A read count that wrapped on a 32-bit
// platform is negative and drops nothing.
func (s *streamTimestamps) drop(consumed int) {
	if consumed <= streamTimestampLookback {
		return
	}
	cutoff := uint64(consumed - streamTimestampLookback)
	for s.n > 1 && s.item(0).end < cutoff {
		s.droppedEnd = s.item(0).end
		*s.item(0) = streamTimestamp{}
		s.head = (s.head + 1) & (len(s.ring) - 1)
		s.n--
	}
	size := len(s.ring)
	for size > streamTimestampsShrink && s.n <= size/4 {
		size /= 2
	}
	if size != len(s.ring) {
		s.resize(size)
	}
}

func (s *streamTimestamps) resize(size int) {
	ring := make([]streamTimestamp, size)
	for i := range s.n {
		ring[i] = *s.item(i)
	}
	s.ring, s.head = ring, 0
}

// thin keeps each pair's larger offset and later capture time. Reassembly
// delivers bytes in sequence order, which can differ from capture order.
func (s *streamTimestamps) thin() {
	n := s.n / 2
	for i := range n {
		left, right := *s.item(2 * i), *s.item(2*i + 1)
		if left.time.After(right.time) {
			right.time = left.time
		}
		*s.item(i) = right
	}
	for i := n; i < s.n; i++ {
		*s.item(i) = streamTimestamp{}
	}
	s.n = n
}

func (s *streamTimestamps) at(offset int) time.Time {
	if s == nil || offset <= 0 {
		return time.Time{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if uint64(offset) <= s.droppedEnd {
		return time.Time{}
	}
	i := sort.Search(s.n, func(i int) bool { return s.item(i).end >= uint64(offset) })
	if i == s.n {
		return time.Time{}
	}
	return s.item(i).time
}

func (s *streamTimestamps) clear() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.ring, s.head, s.n, s.droppedEnd = nil, 0, 0, 0
	s.mu.Unlock()
}
