package bounded

import (
	"sync"
	"time"
)

// Clock supplies observation time. Live capture uses monotonic elapsed time;
// offline replay advances only from monotonic capture timestamps.
type Clock interface {
	Now() time.Time
}

// ClockFunc adapts a function to Clock.
type ClockFunc func() time.Time

func (f ClockFunc) Now() time.Time {
	if f == nil {
		return time.Time{}
	}
	return f()
}

// LiveClock measures monotonic elapsed time from its first observation. It is
// unaffected by wall-clock jumps and safe for concurrent use. The zero value is
// usable.
type LiveClock struct {
	mu    sync.Mutex
	start time.Time
}

// NewLiveClock returns a live clock anchored at the current instant.
func NewLiveClock() *LiveClock {
	return &LiveClock{start: time.Now()}
}

// Now returns the elapsed monotonic time since the clock's anchor.
func (c *LiveClock) Now() time.Time {
	if c == nil {
		return time.Now()
	}
	c.mu.Lock()
	if c.start.IsZero() {
		c.start = time.Now()
	}
	start := c.start
	c.mu.Unlock()
	return start.Add(time.Since(start))
}

// Since returns elapsed monotonic time since t.
func (c *LiveClock) Since(t time.Time) time.Duration {
	if t.IsZero() {
		return 0
	}
	return c.Now().Sub(t)
}

// ReplayClock advances from packet capture timestamps. Timestamps that move
// backward never rewind the clock; zero timestamps are ignored and never
// fabricate a wall-clock observation. The zero value is usable.
type ReplayClock struct {
	mu      sync.Mutex
	current time.Time
}

// NewReplayClock returns a replay clock optionally anchored at initial.
func NewReplayClock(initial ...time.Time) *ReplayClock {
	c := &ReplayClock{}
	if len(initial) > 0 {
		c.Observe(initial[0])
	}
	return c
}

// Observe advances the clock to ts when ts is valid and newer than the current
// observation. It returns the resulting monotonic clock value.
func (c *ReplayClock) Observe(ts time.Time) time.Time {
	if c == nil {
		return ts
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !ts.IsZero() && ts.After(c.current) {
		c.current = ts
	}
	return c.current
}

// Advance is an alias for Observe.
func (c *ReplayClock) Advance(ts time.Time) time.Time { return c.Observe(ts) }

// Now returns the latest observed capture timestamp, or the zero time when no
// valid timestamp has been observed.
func (c *ReplayClock) Now() time.Time {
	if c == nil {
		return time.Time{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.current
}

// Reset clears the clock; intended for tests or new capture domains.
func (c *ReplayClock) Reset() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.current = time.Time{}
	c.mu.Unlock()
}
