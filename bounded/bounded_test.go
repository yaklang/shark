package bounded

import (
	"runtime"
	"testing"
	"time"
)

func TestRingQueueWraparoundAndZeroing(t *testing.T) {
	q := NewRingQueue[*int](4)
	vals := make([]*int, 12)
	for i := range vals {
		v := i
		vals[i] = &v
		q.Push(vals[i])
	}
	if q.Len() != 12 || q.Cap() < 12 {
		t.Fatalf("len=%d cap=%d", q.Len(), q.Cap())
	}
	for i := 0; i < 6; i++ {
		got, ok := q.Pop()
		if !ok || got != vals[i] {
			t.Fatalf("pop %d: %v ok=%v want=%p", i, got, ok, vals[i])
		}
		// Every popped slot must be cleared immediately.
		for _, slot := range q.buf {
			if slot == vals[i] {
				t.Fatalf("popped pointer still retained at slot for item %d", i)
			}
		}
	}
	if q.Len() != 6 {
		t.Fatalf("len=%d", q.Len())
	}
	for i := 6; i < 8; i++ {
		v := &vals[i]
		q.Push(*v)
	}
	if q.Slice()[0] != vals[6] || q.Slice()[1] != vals[7] {
		t.Fatalf("unexpected FIFO order")
	}
}

func TestRingQueuePopWhileAndRelease(t *testing.T) {
	q := NewRingQueue[[]byte](2)
	q.Push([]byte("a"))
	q.Push([]byte("b"))
	q.Push([]byte("c"))
	popped := q.PopWhile(func(b []byte) bool { return string(b) != "c" })
	if len(popped) != 2 || string(popped[0]) != "a" || string(popped[1]) != "b" {
		t.Fatalf("popped=%q", popped)
	}
	if q.Len() != 1 {
		t.Fatalf("len=%d", q.Len())
	}
	head, _ := q.Peek()
	if string(head) != "c" {
		t.Fatalf("head=%q", head)
	}
	q.PopWhile(func([]byte) bool { return true })
	if q.Len() != 0 {
		t.Fatalf("len=%d", q.Len())
	}
	runtime.GC()
}

func TestClocks(t *testing.T) {
	live := NewLiveClock()
	a := live.Now()
	time.Sleep(time.Millisecond)
	b := live.Now()
	if !b.After(a) {
		t.Fatalf("live clock did not advance: %v -> %v", a, b)
	}
	var zero LiveClock
	if zero.Now().IsZero() {
		t.Fatalf("zero live clock must return real time")
	}

	replay := NewReplayClock()
	if !replay.Now().IsZero() {
		t.Fatalf("fresh replay clock must be zero")
	}
	base := time.Unix(100, 0)
	if got := replay.Observe(time.Time{}); !got.IsZero() {
		t.Fatalf("zero timestamp fabricated %v", got)
	}
	if got := replay.Observe(base); !got.Equal(base) {
		t.Fatalf("got=%v", got)
	}
	if got := replay.Observe(base.Add(-time.Hour)); !got.Equal(base) {
		t.Fatalf("regression rewound clock: %v", got)
	}
	if got := replay.Observe(base.Add(time.Second)); !got.Equal(base.Add(time.Second)) {
		t.Fatalf("got=%v", got)
	}
}

func TestLRUMapCapacityAndExpiry(t *testing.T) {
	base := time.Unix(1000, 0)
	var evicted []Eviction[string, int]
	m := NewLRUMapWithTTL[string, int](2, 10*time.Second, func(e Eviction[string, int]) {
		evicted = append(evicted, e)
	})
	m.SetAt("a", 1, base)
	m.SetAt("b", 2, base.Add(time.Second))
	if v, ok := m.GetAt("a", base.Add(2*time.Second)); !ok || v != 1 {
		t.Fatalf("a=%v ok=%v", v, ok)
	}
	m.SetAt("c", 3, base.Add(3*time.Second))
	if len(evicted) != 1 || evicted[0].Key != "b" || evicted[0].Reason != EvictCapacity {
		t.Fatalf("evicted=%+v", evicted)
	}
	if v, ok := m.GetAt("c", base.Add(12*time.Second)); !ok || v != 3 {
		t.Fatalf("c should still exist at touch time: v=%v ok=%v len=%d", v, ok, m.Len())
	}
	more := m.Cleanup(base.Add(22 * time.Second))
	if len(more) != 1 {
		t.Fatalf("expected idle expiry of c, got %+v len=%d", more, m.Len())
	}
	for _, ev := range more {
		if ev.Reason != EvictExpired {
			t.Fatalf("reason=%s", ev.Reason)
		}
	}
	if m.Len() != 0 {
		t.Fatalf("len=%d", m.Len())
	}
}
