package utils

import (
	"container/list"
	"sync"
	"time"
)

// LRUCache stores immutable compiled plans. Loaders run outside the lock.
type LRUCache[T any] struct {
	mu    sync.Mutex
	max   int
	order list.List
	items map[string]*list.Element
}
type entry[T any] struct {
	k string
	v T
}

func NewLRUCache[T any](max int) *LRUCache[T] {
	return &LRUCache[T]{max: max, items: make(map[string]*list.Element)}
}
func (c *LRUCache[T]) GetOrLoad(key string, load func() (T, error)) (T, error) {
	c.mu.Lock()
	if e := c.items[key]; e != nil {
		c.order.MoveToFront(e)
		c.mu.Unlock()
		return e.Value.(entry[T]).v, nil
	}
	c.mu.Unlock()
	v, err := load()
	if err != nil {
		return v, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.items[key]; e != nil {
		return e.Value.(entry[T]).v, nil
	}
	c.items[key] = c.order.PushFront(entry[T]{key, v})
	if c.order.Len() > c.max {
		e := c.order.Back()
		delete(c.items, e.Value.(entry[T]).k)
		c.order.Remove(e)
	}
	return v, nil
}

// TTLCache expires inactive shared capture handles. A stale timer must never
// close the new handle of a reopened device.
type TTLCache[T any] struct {
	mu     sync.Mutex
	ttl    time.Duration
	items  map[string]*timerEntry[T]
	expire func(string, T)
}
type timerEntry[T any] struct {
	v     T
	timer *time.Timer
}

func NewTTLCache[T any](ttl time.Duration) *TTLCache[T] {
	return &TTLCache[T]{ttl: ttl, items: make(map[string]*timerEntry[T])}
}
func (c *TTLCache[T]) SetExpirationCallback(f func(string, T)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expire = f
}
func (c *TTLCache[T]) refresh(k string, v T) {
	if old := c.items[k]; old != nil {
		old.timer.Stop()
	}
	e := &timerEntry[T]{v: v}
	c.items[k] = e
	e.timer = time.AfterFunc(c.ttl, func() { c.remove(k, e) })
}
func (c *TTLCache[T]) Set(k string, v T) { c.mu.Lock(); defer c.mu.Unlock(); c.refresh(k, v) }
func (c *TTLCache[T]) Get(k string) (T, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.items[k]; e != nil {
		c.refresh(k, e.v)
		return e.v, true
	}
	var zero T
	return zero, false
}
func (c *TTLCache[T]) Remove(k string) { c.remove(k, nil) }

func (c *TTLCache[T]) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.items {
		if e != nil && e.timer != nil {
			e.timer.Stop()
		}
		delete(c.items, k)
	}
}
func (c *TTLCache[T]) remove(k string, want *timerEntry[T]) {
	c.mu.Lock()
	e := c.items[k]
	if e == nil || want != nil && e != want {
		c.mu.Unlock()
		return
	}
	delete(c.items, k)
	e.timer.Stop()
	f := c.expire
	c.mu.Unlock()
	if f != nil {
		f(k, e.v)
	}
}
