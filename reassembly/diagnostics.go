package reassembly

import (
	"net"
	"time"
)

// Test- and diagnostics-friendly views over internal reassembly state. These
// do not expose mutable internal containers.

func (p *TrafficPool) PendingBytes() int {
	if p == nil {
		return 0
	}
	return p.pendingBytes
}

func (p *TrafficPool) PendingSegments() int {
	if p == nil {
		return 0
	}
	return p.pendingSegments
}

func (p *TrafficPool) IsClosed() bool {
	return p == nil || p.closed
}

func (p *TrafficPool) ReservePending(bytes, segments int) bool {
	if p == nil {
		return false
	}
	return p.reservePending(bytes, segments)
}

func (p *TrafficPool) ReleasePending(bytes, segments int) {
	if p != nil {
		p.releasePending(bytes, segments)
	}
}

func (p *TrafficPool) FlowCount() int {
	if p == nil || p.flowCache == nil {
		return 0
	}
	return p.flowCache.Count()
}

func (p *TrafficPool) RetiredFlowCount() int {
	if p == nil || p.flowCache == nil {
		return 0
	}
	p.flowCache.mu.Lock()
	defer p.flowCache.mu.Unlock()
	return len(p.flowCache.retired)
}

func (p *TrafficPool) FlowHash(netType, srcAddr, dstAddr string) string {
	return p.flowhash(netType, srcAddr, dstAddr)
}

func (p *TrafficPool) AddrHash(netType string, src, dst *net.TCPAddr) string {
	return p.addrHash(netType, src, dst)
}

func (p *TrafficPool) ForEachFlow(fn func(string, *TrafficFlow)) {
	if p == nil || p.flowCache == nil {
		return
	}
	p.flowCache.ForEach(fn)
}

func (p *TrafficPool) CloseFlowCache() {
	if p != nil && p.flowCache != nil {
		p.flowCache.Close()
	}
}

func (p *TrafficPool) WorkerCount() int {
	if p == nil || p.parallel == nil {
		return 0
	}
	return len(p.parallel.workers)
}

func (p *TrafficPool) WorkerPool(index int) *TrafficPool {
	if p == nil || p.parallel == nil || index < 0 || index >= len(p.parallel.workers) {
		return nil
	}
	return p.parallel.workers[index].pool
}

func (p *TrafficPool) WorkerBudgetSnapshot() (bytes, segments, flows int) {
	if p == nil || p.parallel == nil || p.parallel.budget == nil {
		return 0, 0, 0
	}
	b := p.parallel.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.bytes, b.segments, b.flows
}

func (p *TrafficPool) SingleDiagnosticLimits() uint64 {
	if p == nil {
		return 0
	}
	return p.singleDiagnostics.limits.Load()
}

func (f *TrafficFlow) HasPendingFrame() bool {
	return f != nil && f.frame != nil
}

func (c *TrafficConnection) SynSeen() bool {
	return c != nil && c.synSeen
}

func (c *TrafficConnection) Initialized() bool {
	return c != nil && c.initialed
}

func (c *TrafficConnection) InitialSequence() uint32 {
	if c == nil {
		return 0
	}
	return c.isn
}

func (c *TrafficConnection) NextSequence() uint32 {
	if c == nil {
		return 0
	}
	return c.nextSeq
}

// SetSequenceState updates the passive sequence cursor; intended for tests and
// synthetic session setup.
func (c *TrafficConnection) SetSequenceState(initialized, synSeen bool, isn, nextSeq uint32) {
	if c == nil {
		return
	}
	c.initialed, c.synSeen, c.isn, c.nextSeq = initialized, synSeen, isn, nextSeq
}

// NewConnectionWithSequenceState creates a detached connection cursor state
// for synthetic protocol tests.
func NewConnectionWithSequenceState(initialized, synSeen bool, isn, nextSeq uint32) *TrafficConnection {
	return &TrafficConnection{initialed: initialized, synSeen: synSeen, isn: isn, nextSeq: nextSeq}
}

func (f *TrafficFlow) SetReassemblyIncomplete(v bool) {
	if f != nil {
		f.reassemblyIncomplete = v
	}
}

func (c *TrafficConnection) SetSYNSeen(v bool) {
	if c != nil {
		c.synSeen = v
	}
}

// Seen returns the flow's last capture-domain observation time.
func (f *TrafficFlow) Seen() time.Time {
	if f == nil {
		return time.Time{}
	}
	return f.seen
}

func (c *TrafficConnection) SetNextSequence(next uint32) {
	if c != nil {
		c.nextSeq = next
	}
}

func (p *TrafficPool) WorkerBudgetBytes() int {
	if p == nil || p.parallel == nil || p.parallel.budget == nil {
		return 0
	}
	b := p.parallel.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.bytes
}

func (p *TrafficPool) WorkerBudgetSegments() int {
	if p == nil || p.parallel == nil || p.parallel.budget == nil {
		return 0
	}
	b := p.parallel.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.segments
}

func (p *TrafficPool) WorkerBudgetFlows() int {
	if p == nil || p.parallel == nil || p.parallel.budget == nil {
		return 0
	}
	b := p.parallel.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.flows
}

// SetStreamSession installs or replaces the flow's L7 session slot.
func (f *TrafficFlow) SetStreamSession(session StreamSession) {
	if f != nil {
		f.session = session
	}
}

// HasTimestamps reports whether the timestamp ring is attached to this connection.
func (c *TrafficConnection) HasTimestamps() bool {
	return c != nil && c.timestamps != nil
}
