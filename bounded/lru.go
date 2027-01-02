package bounded

import "time"

// Eviction reasons reported by LRUMap.
const (
	EvictCapacity = "capacity"
	EvictExpired  = "expired"
	EvictRemoved  = "removed"
)

// Eviction reports one entry removed from an LRUMap and why.
type Eviction[K comparable, V any] struct {
	Key    K
	Value  V
	Reason string
}

type lruEntry[K comparable, V any] struct {
	key        K
	value      V
	lastUsed   time.Time
	prev, next *lruEntry[K, V]
}

// LRUMap is a bounded least-recently-used map with optional idle-time expiry.
// Its zero value is not usable; construct it with NewLRUMap or
// NewLRUMapWithTTL.
type LRUMap[K comparable, V any] struct {
	capacity int
	ttl      time.Duration
	items    map[K]*lruEntry[K, V]
	oldest   *lruEntry[K, V]
	newest   *lruEntry[K, V]
	onEvict  func(Eviction[K, V])
}

// NewLRUMap creates an LRU map bounded to capacity entries. A non-positive
// capacity disables capacity-based eviction.
func NewLRUMap[K comparable, V any](capacity int) *LRUMap[K, V] {
	m := &LRUMap[K, V]{items: make(map[K]*lruEntry[K, V])}
	m.capacity = capacity
	return m
}

// NewLRUMapWithTTL creates an LRU map with idle-time expiry. onEvict is optional
// and called for every removed entry (capacity, expiry, delete and clear).
func NewLRUMapWithTTL[K comparable, V any](capacity int, ttl time.Duration, onEvict func(Eviction[K, V])) *LRUMap[K, V] {
	m := NewLRUMap[K, V](capacity)
	m.ttl = ttl
	m.onEvict = onEvict
	return m
}

// SetOnEvict installs an eviction callback.
func (m *LRUMap[K, V]) SetOnEvict(fn func(Eviction[K, V])) { m.onEvict = fn }

// UpdateLimits adjusts capacity and idle TTL without discarding resident
// entries. Overflow is evicted eagerly by capacity order.
func (m *LRUMap[K, V]) UpdateLimits(capacity int, ttl time.Duration) []Eviction[K, V] {
	if m == nil {
		return nil
	}
	m.capacity = capacity
	m.ttl = ttl
	var evicted []Eviction[K, V]
	for m.capacity > 0 && len(m.items) > m.capacity && m.oldest != nil {
		evicted = append(evicted, m.removeLocked(m.oldest, EvictCapacity)...)
	}
	return evicted
}

// SetAt inserts or updates key using now for recency bookkeeping. It returns
// the entries evicted due to capacity or idle expiry. Expired existing entries
// may also be removed before insertion.
func (m *LRUMap[K, V]) SetAt(key K, value V, now time.Time) []Eviction[K, V] {
	if m == nil {
		return nil
	}
	if m.items == nil {
		m.items = make(map[K]*lruEntry[K, V])
	}
	var evicted []Eviction[K, V]
	if m.ttl > 0 && !now.IsZero() {
		evicted = append(evicted, m.cleanupLocked(now)...)
	}
	if existing := m.items[key]; existing != nil {
		existing.value = value
		existing.lastUsed = now
		m.moveToFront(existing)
		return evicted
	}
	for m.capacity > 0 && len(m.items) >= m.capacity && m.oldest != nil {
		evicted = append(evicted, m.removeLocked(m.oldest, EvictCapacity)...)
	}
	e := &lruEntry[K, V]{key: key, value: value, lastUsed: now}
	m.items[key] = e
	m.pushFront(e)
	return evicted
}

// Set inserts or updates using the current wall clock.
func (m *LRUMap[K, V]) Set(key K, value V) []Eviction[K, V] {
	return m.SetAt(key, value, time.Now())
}

// GetAt looks up key, expires idle entries as of now, and marks a hit as most
// recently used.
func (m *LRUMap[K, V]) GetAt(key K, now time.Time) (V, bool) {
	var zero V
	if m == nil || m.items == nil {
		return zero, false
	}
	if m.ttl > 0 && !now.IsZero() {
		m.cleanupLocked(now)
	}
	e := m.items[key]
	if e == nil {
		return zero, false
	}
	e.lastUsed = now
	m.moveToFront(e)
	return e.value, true
}

// Get looks up key using the current wall clock.
func (m *LRUMap[K, V]) Get(key K) (V, bool) { return m.GetAt(key, time.Now()) }

// Peek returns a value without updating recency.
func (m *LRUMap[K, V]) Peek(key K) (V, bool) {
	var zero V
	if m == nil || m.items == nil {
		return zero, false
	}
	e := m.items[key]
	if e == nil {
		return zero, false
	}
	return e.value, true
}

// Delete removes key and reports the removed value plus eviction event.
func (m *LRUMap[K, V]) Delete(key K) (V, bool) {
	var zero V
	if m == nil || m.items == nil {
		return zero, false
	}
	e := m.items[key]
	if e == nil {
		return zero, false
	}
	v := e.value
	m.removeLocked(e, EvictRemoved)
	return v, true
}

// Cleanup removes entries idle for at least the configured TTL as of now.
func (m *LRUMap[K, V]) Cleanup(now time.Time) []Eviction[K, V] {
	if m == nil || m.ttl <= 0 || now.IsZero() {
		return nil
	}
	return m.cleanupLocked(now)
}

func (m *LRUMap[K, V]) cleanupLocked(now time.Time) []Eviction[K, V] {
	var evicted []Eviction[K, V]
	for m.oldest != nil {
		e := m.oldest
		if e.lastUsed.IsZero() || now.Sub(e.lastUsed) < m.ttl {
			break
		}
		evicted = append(evicted, m.removeLocked(e, EvictExpired)...)
	}
	return evicted
}

// Len returns the number of resident entries.
func (m *LRUMap[K, V]) Len() int {
	if m == nil {
		return 0
	}
	return len(m.items)
}

// Cap returns the configured capacity.
func (m *LRUMap[K, V]) Cap() int {
	if m == nil {
		return 0
	}
	return m.capacity
}

// Clear removes all entries.
func (m *LRUMap[K, V]) Clear() []Eviction[K, V] {
	if m == nil || len(m.items) == 0 {
		return nil
	}
	var evicted []Eviction[K, V]
	for m.oldest != nil {
		evicted = append(evicted, m.removeLocked(m.oldest, EvictRemoved)...)
	}
	return evicted
}

func (m *LRUMap[K, V]) removeLocked(e *lruEntry[K, V], reason string) []Eviction[K, V] {
	m.unlink(e)
	delete(m.items, e.key)
	ev := Eviction[K, V]{Key: e.key, Value: e.value, Reason: reason}
	e.prev, e.next = nil, nil
	e.value = *new(V)
	if m.onEvict != nil {
		m.onEvict(ev)
	}
	return []Eviction[K, V]{ev}
}

// pushFront appends e as the most-recently-used entry (tail of the list from
// oldest to newest).
func (m *LRUMap[K, V]) pushFront(e *lruEntry[K, V]) {
	e.next = nil
	e.prev = m.newest
	if m.newest != nil {
		m.newest.next = e
	} else {
		m.oldest = e
	}
	m.newest = e
}

func (m *LRUMap[K, V]) moveToFront(e *lruEntry[K, V]) {
	if e == m.newest {
		return
	}
	m.unlink(e)
	m.pushFront(e)
}

func (m *LRUMap[K, V]) unlink(e *lruEntry[K, V]) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		m.oldest = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		m.newest = e.prev
	}
	e.prev, e.next = nil, nil
}
