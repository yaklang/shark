package reassembly

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// flowEntry is embedded in TrafficFlow: the cache links flows directly and
// keeps one key copy, in its map, besides the flow's own.
type flowEntry struct {
	seen          time.Time
	prev, next    *TrafficFlow
	captureDomain *flowCaptureClock
	expiryIndex   int
}

type retiredFlow struct {
	flow   *TrafficFlow
	reason TrafficFlowCloseReason
}

// One expiry worker per capture, with synchronous retirement under the pool's
// lock. A generic TTL cache spawns insertion/eviction goroutines per connection;
// during a connection flood those goroutines can retain an unbounded backlog.
type trafficFlowCache struct {
	mu             sync.Mutex
	items          map[FlowKey]*TrafficFlow
	oldest, newest *TrafficFlow
	retired        []retiredFlow
	hasRetired     atomic.Bool
	recent         *TrafficFlow
	capacity       int
	ttl            time.Duration
	stop, done     chan struct{}
	closeOnce      sync.Once
	budget         *reassemblyBudget
	checkExpiry    bool
	captureReplay  bool
	disableIdle    bool
	captureDomains map[CaptureDomain]*flowCaptureClock
}

func newTrafficFlowCache(options TCPReassemblyOptions) *trafficFlowCache {
	return &trafficFlowCache{items: make(map[FlowKey]*TrafficFlow), capacity: options.MaxFlows, ttl: options.IdleTimeout, stop: make(chan struct{}), done: make(chan struct{}), checkExpiry: true, captureReplay: options.captureReplay, disableIdle: options.disableIdleExpiry}
}

func (c *trafficFlowCache) unlink(e *TrafficFlow) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		c.oldest = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		c.newest = e.prev
	}
	e.prev, e.next = nil, nil
}

func (c *trafficFlowCache) touch(e *TrafficFlow, now time.Time) {
	if c.captureReplay && !c.disableIdle {
		c.touchCaptureEntry(e, now)
	} else if !c.captureReplay || now.After(e.seen) {
		e.seen = now
	}
	c.recent = e
	if c.newest == e {
		return
	}
	if e.prev != nil || e.next != nil || c.oldest == e {
		c.unlink(e)
	}
	e.prev = c.newest
	if c.newest != nil {
		c.newest.next = e
	} else {
		c.oldest = e
	}
	c.newest = e
}

func (c *trafficFlowCache) retire(e *TrafficFlow, reason TrafficFlowCloseReason) {
	c.removeCaptureEntry(e)
	c.unlink(e)
	delete(c.items, e.key)
	if c.budget != nil {
		c.budget.releaseFlows(1)
	}
	c.retired = append(c.retired, retiredFlow{e, reason})
	c.hasRetired.Store(true)
	if c.recent == e {
		c.recent = nil
	}
}

func (c *trafficFlowCache) Get(key FlowKey) (*TrafficFlow, bool) {
	return c.GetAt(key, time.Time{})
}

func (c *trafficFlowCache) GetAt(key FlowKey, captured time.Time) (*TrafficFlow, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.captureReplay && !c.disableIdle {
		c.expireCaptureDomain(key.Domain, captured)
	}
	e := c.recent
	if e == nil || e.key != key {
		e = c.items[key]
	}
	if e == nil {
		return nil, false
	}
	now := captured
	if !c.captureReplay {
		now = time.Now()
	}
	if !c.captureReplay && !c.disableIdle && c.checkExpiry && now.Sub(e.seen) >= c.ttl {
		c.retire(e, TrafficFlowCloseReason_INACTIVE)
		return nil, false
	}
	c.touch(e, now)
	return e, true
}

func (c *trafficFlowCache) Set(key FlowKey, flow *TrafficFlow) bool {
	return c.SetAt(key, flow, time.Time{})
}

func (c *trafficFlowCache) SetAt(key FlowKey, flow *TrafficFlow, captured time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := captured
	if !c.captureReplay {
		now = time.Now()
	} else if !c.disableIdle {
		c.expireCaptureDomain(key.Domain, captured)
	}
	if old := c.items[key]; old != nil {
		if old == flow {
			c.touch(old, now)
			return true
		}
		c.retire(old, TrafficFlowCloseReason_INACTIVE)
	}
	for len(c.items) >= c.capacity {
		c.retire(c.oldest, TrafficFlowCloseReason_RESOURCE_LIMIT)
	}
	if c.budget != nil {
		for !c.budget.reserveFlow() {
			if c.oldest == nil {
				flow.pool.counters.limits.Add(1)
				flow.pool.parallel.fail(fmt.Errorf("TCP worker global flow limit exceeded"))
				return false
			}
			c.retire(c.oldest, TrafficFlowCloseReason_RESOURCE_LIMIT)
		}
	}
	flow.key = key
	c.items[key] = flow
	c.touch(flow, now)
	return true
}

func (c *trafficFlowCache) Remove(key FlowKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.items[key]; e != nil {
		c.removeCaptureEntry(e)
		c.unlink(e)
		delete(c.items, key)
		if c.budget != nil {
			c.budget.releaseFlows(1)
		}
		if c.recent == e {
			c.recent = nil
		}
	}
}

func (c *trafficFlowCache) Count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

func (c *trafficFlowCache) ForEach(h func(string, *TrafficFlow)) {
	c.mu.Lock()
	flows := make([]*TrafficFlow, 0, len(c.items))
	for _, e := range c.items {
		flows = append(flows, e)
	}
	c.mu.Unlock()
	// Stable close order also makes the first reported trailing sequence gap
	// deterministic when several captured flows end incomplete.
	slices.SortFunc(flows, func(a, b *TrafficFlow) int {
		// Endpoint hashes are deliberately independent of capture domains.
		// Distinct interfaces/generations can therefore have the same hash;
		// the capture-local allocation sequence supplies a stable tie break.
		return cmp.Or(strings.Compare(a.Hash, b.Hash), cmp.Compare(a.Index, b.Index))
	})
	for _, f := range flows {
		h(f.Hash, f)
	}
}

func (c *trafficFlowCache) expire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.captureReplay || c.disableIdle {
		return
	}
	now := time.Now()
	for c.oldest != nil && now.Sub(c.oldest.seen) >= c.ttl {
		c.retire(c.oldest, TrafficFlowCloseReason_INACTIVE)
	}
}

func (c *trafficFlowCache) takeRetired() []retiredFlow {
	if !c.hasRetired.Load() {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	retired := c.retired
	c.retired = nil
	c.hasRetired.Store(false)
	return retired
}

func (c *trafficFlowCache) Close() {
	c.closeOnce.Do(func() {
		close(c.stop)
		<-c.done
		c.mu.Lock()
		if c.budget != nil {
			c.budget.releaseFlows(len(c.items))
		}
		c.items = nil
		c.captureDomains = nil
		c.oldest, c.newest = nil, nil
		c.recent = nil
		c.retired = nil
		c.hasRetired.Store(false)
		c.mu.Unlock()
	})
}
