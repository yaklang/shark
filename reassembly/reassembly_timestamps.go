package reassembly

import (
	"sort"
	"sync"
	"time"

	"github.com/yaklang/shark/bounded"
)

type streamTimestamp struct {
	end  uint64
	time time.Time
}

// Readers run concurrently with capture. Store byte offsets rather than
// payloads, and find message completion timestamps in O(log n). A bounded ring
// queue owns the ordered segments so retired slots are zeroed immediately.
type streamTimestamps struct {
	mu    sync.RWMutex
	items bounded.RingQueue[streamTimestamp]
}

func (s *streamTimestamps) add(size int, ts time.Time) {
	s.mu.Lock()
	var end uint64
	if n := s.items.Len(); n > 0 {
		if last, ok := s.items.At(n - 1); ok {
			end = last.end
		}
	}
	s.items.Push(streamTimestamp{end: end + uint64(size), time: ts})
	s.mu.Unlock()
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
	n := s.items.Len()
	i := sort.Search(n, func(i int) bool {
		item, ok := s.items.At(i)
		return ok && item.end >= uint64(offset)
	})
	if i == n {
		return time.Time{}
	}
	item, _ := s.items.At(i)
	return item.time
}

func (s *streamTimestamps) clear() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.items.Clear()
	s.mu.Unlock()
}
