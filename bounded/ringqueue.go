package bounded

// RingQueue is a FIFO ring queue that clears removed slots immediately. It
// grows geometrically when full; callers bound the number of live elements.
type RingQueue[T any] struct {
	buf  []T
	head int
	size int
}

// NewRingQueue returns a queue with the requested initial capacity. A
// non-positive capacity starts empty and grows on demand.
func NewRingQueue[T any](capacity int) *RingQueue[T] {
	if capacity < 0 {
		capacity = 0
	}
	return &RingQueue[T]{buf: make([]T, capacity)}
}

// Push appends v at the tail. Enqueue is an alias.
func (q *RingQueue[T]) Push(v T) {
	if q == nil {
		return
	}
	if q.size == len(q.buf) {
		q.grow()
	}
	idx := (q.head + q.size) % len(q.buf)
	q.buf[idx] = v
	q.size++
}

// Enqueue appends v and always returns true so it can be used in truthy
// contexts; the queue grows rather than rejecting values.
func (q *RingQueue[T]) Enqueue(v T) bool {
	q.Push(v)
	return true
}

func (q *RingQueue[T]) grow() {
	oldCap := len(q.buf)
	newCap := oldCap * 2
	if newCap == 0 {
		newCap = 1
	}
	next := make([]T, newCap)
	if q.size > 0 {
		if q.head+q.size <= oldCap {
			copy(next, q.buf[q.head:q.head+q.size])
		} else {
			n := copy(next, q.buf[q.head:])
			copy(next[n:], q.buf[:q.head+q.size-oldCap])
		}
	}
	q.buf = next
	q.head = 0
}

// Pop removes and returns the head element. The vacated slot is cleared to
// its zero value before return.
func (q *RingQueue[T]) Pop() (T, bool) {
	var zero T
	if q == nil || q.size == 0 {
		return zero, false
	}
	idx := q.head
	v := q.buf[idx]
	q.buf[idx] = zero
	q.head = (q.head + 1) % len(q.buf)
	q.size--
	if q.size == 0 {
		q.head = 0
	}
	return v, true
}

// Dequeue is an alias for Pop.
func (q *RingQueue[T]) Dequeue() (T, bool) { return q.Pop() }

// Peek returns the head element without removing it.
func (q *RingQueue[T]) Peek() (T, bool) {
	var zero T
	if q == nil || q.size == 0 {
		return zero, false
	}
	return q.buf[q.head], true
}

// Front is an alias for Peek.
func (q *RingQueue[T]) Front() (T, bool) { return q.Peek() }

// At returns the element at logical index i without removing it.
func (q *RingQueue[T]) At(i int) (T, bool) {
	var zero T
	if q == nil || i < 0 || i >= q.size {
		return zero, false
	}
	return q.buf[(q.head+i)%len(q.buf)], true
}

// PopWhile removes the longest prefix for which predicate returns true and
// returns the removed elements in order. Removed slots are zeroed.
func (q *RingQueue[T]) PopWhile(predicate func(T) bool) []T {
	if q == nil || predicate == nil || q.size == 0 {
		return nil
	}
	var out []T
	for q.size > 0 {
		v := q.buf[q.head]
		if !predicate(v) {
			break
		}
		var zero T
		q.buf[q.head] = zero
		q.head = (q.head + 1) % len(q.buf)
		q.size--
		out = append(out, v)
	}
	if q.size == 0 {
		q.head = 0
	}
	return out
}

// PopPrefix is an alias for PopWhile.
func (q *RingQueue[T]) PopPrefix(predicate func(T) bool) []T {
	return q.PopWhile(predicate)
}

// Len returns the number of queued elements.
func (q *RingQueue[T]) Len() int {
	if q == nil {
		return 0
	}
	return q.size
}

// Size is an alias for Len.
func (q *RingQueue[T]) Size() int { return q.Len() }

// Cap returns the current backing capacity.
func (q *RingQueue[T]) Cap() int {
	if q == nil {
		return 0
	}
	return len(q.buf)
}

// IsEmpty reports whether the queue has no elements.
func (q *RingQueue[T]) IsEmpty() bool { return q.Len() == 0 }

// Clear removes all elements and zeroes every slot.
func (q *RingQueue[T]) Clear() {
	if q == nil {
		return
	}
	var zero T
	for i := range q.buf {
		q.buf[i] = zero
	}
	q.head, q.size = 0, 0
}

// Slice returns an owned copy of queued elements in FIFO order.
func (q *RingQueue[T]) Slice() []T {
	if q == nil || q.size == 0 {
		return nil
	}
	out := make([]T, q.size)
	for i := 0; i < q.size; i++ {
		out[i] = q.buf[(q.head+i)%len(q.buf)]
	}
	return out
}
