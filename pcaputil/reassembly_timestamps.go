package pcaputil

import (
	"sort"
	"sync"
	"time"
)

const (
	// Message ends are resolved by a bufio.Reader of the default size, so they
	// trail the stream's read count by at most its buffer.
	streamTimestampLookback = 4096
	maxStreamTimestamps     = 16 << 10
)

type streamTimestamp struct {
	end  uint64
	time time.Time
}

// Readers run concurrently with capture. Store byte offsets rather than
// payloads, and find message completion timestamps in O(log n).
type streamTimestamps struct {
	mu    sync.RWMutex
	items []streamTimestamp
}

// add records size bytes captured at ts. consumed is the number of stream bytes
// already read; offsets no reader can ask about any more are dropped.
func (s *streamTimestamps) add(size int, ts time.Time, consumed int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	end := uint64(size)
	if n := len(s.items); n > 0 {
		last := &s.items[n-1]
		if last.time == ts {
			last.end += end
			return
		}
		end += last.end
	}
	for len(s.items) > 1 && s.items[0].end+streamTimestampLookback < uint64(consumed) {
		s.items = s.items[1:]
	}
	if len(s.items) == maxStreamTimestamps {
		s.thin()
	}
	s.items = append(s.items, streamTimestamp{end: end, time: ts})
}

// thin keeps each pair's larger offset and later capture time. Reassembly
// delivers bytes in sequence order, which can differ from capture order.
func (s *streamTimestamps) thin() {
	n := len(s.items) / 2
	for i := range n {
		left, right := s.items[2*i], s.items[2*i+1]
		if left.time.After(right.time) {
			right.time = left.time
		}
		s.items[i] = right
	}
	s.items = s.items[:n]
}

func (s *streamTimestamps) at(offset int) time.Time {
	if s == nil {
		return time.Time{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if offset <= 0 {
		return time.Time{}
	}
	i := sort.Search(len(s.items), func(i int) bool { return s.items[i].end >= uint64(offset) })
	if i == len(s.items) {
		return time.Time{}
	}
	return s.items[i].time
}

func (s *streamTimestamps) clear() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.items = nil
	s.mu.Unlock()
}
