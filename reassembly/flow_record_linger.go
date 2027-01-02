package reassembly

import (
	"container/heap"
	"sync/atomic"
	"time"

	"github.com/yaklang/shark/flowrecord"
)

// TCPFinalACKGrace bounds how long a FIN-closed flow's record waits for the
// ACK of the last FIN.
const TCPFinalACKGrace = time.Second

// Keep small backing arrays for reuse without retaining a burst indefinitely.
const maxRetainedRecordSlots = 1024

// Live capture has one monotonic clock. Only replay needs separate heaps
// for non-default capture domains.
func (p *TrafficPool) recordHeap(domain CaptureDomain) *recordHeap {
	if !p.options.captureReplay || domain == (CaptureDomain{}) {
		return &p.lingering
	}
	return p.replayRecords[domain]
}

func (p *TrafficPool) liveClockOrigin() time.Time {
	if p.owner != nil {
		return p.owner.liveSince
	}
	return p.liveSince
}

func (p *TrafficPool) recordTime(captured int64) int64 {
	if p.options.captureReplay {
		return captured
	}
	return int64(time.Since(p.liveClockOrigin()))
}

func (t *TrafficFlow) closeRecord(reason TrafficFlowCloseReason) {
	p := t.pool
	if reason != TrafficFlowCloseReason_FIN || p.closed || p.options.captureReplay && t.lastSeen == 0 {
		p.emitRecord(t.tcpRecord(reason))
		return
	}
	h := p.recordHeap(t.key.Domain)
	if h == nil {
		if p.replayRecords == nil {
			p.replayRecords = make(map[CaptureDomain]*recordHeap)
		}
		h = new(recordHeap)
		p.replayRecords[t.key.Domain] = h
	}
	t.recordDue = p.recordTime(t.lastSeen) + int64(TCPFinalACKGrace)
	heap.Push(h, t)
	if p.owner != nil && !p.options.captureReplay && len(*h) == 1 {
		p.hasLingering.Store(true)
	}
}

type recordHeap []*TrafficFlow

func (h recordHeap) Len() int { return len(h) }
func (h recordHeap) Less(i, j int) bool {
	if h[i].recordDue == h[j].recordDue {
		return h[i].Index < h[j].Index
	}
	return h[i].recordDue < h[j].recordDue
}
func (h recordHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].recordIndex, h[j].recordIndex = i+1, j+1
}
func (h *recordHeap) Push(v any) {
	t := v.(*TrafficFlow)
	*h = append(*h, t)
	t.recordIndex = len(*h)
}
func (h *recordHeap) Pop() any {
	last := len(*h) - 1
	t := (*h)[last]
	(*h)[last] = nil
	*h = (*h)[:last]
	t.recordIndex = 0
	return t
}

func (t *TrafficFlow) finishRecord() {
	if t.recordIndex == 0 {
		return
	}
	p := t.pool
	h := p.recordHeap(t.key.Domain)
	heap.Remove(h, t.recordIndex-1)
	if len(*h) == 0 {
		if p.owner != nil && !p.options.captureReplay {
			p.hasLingering.Store(false)
		}
		if h != &p.lingering {
			delete(p.replayRecords, t.key.Domain)
		} else if cap(*h) > maxRetainedRecordSlots {
			*h = nil
		}
	}
	p.emitRecord(t.tcpRecord(TrafficFlowCloseReason_FIN))
}

func (h *recordHeap) flush(now int64) {
	for len(*h) > 0 && (*h)[0].recordDue <= now {
		(*h)[0].finishRecord()
	}
}

// The ticker owns the batch and drains it synchronously before it can
// signal completion to Close. Expiry callbacks run outside the dispatcher and pool locks.
type recordBatch []*FlowRecord

func (p *TrafficPool) emitRecord(rec *FlowRecord) {
	if rec == nil {
		return
	}
	if p.expiring != nil {
		p.expiring = append(p.expiring, rec)
		return
	}
	if r := p.liveRecords.Load(); r != nil {
		r.Emit(rec)
	}
}

func (b recordBatch) emit(r *flowrecord.Recorder) recordBatch {
	for i, rec := range b {
		if r != nil {
			r.Emit(rec)
		}
		b[i] = nil
	}
	if cap(b) > maxRetainedRecordSlots {
		return recordBatch{}
	}
	return b[:0]
}

func (p *TrafficPool) expireLive(batch recordBatch, idle bool) recordBatch {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return batch
	}
	p.expiring = batch
	if idle {
		p.flowCache.expire()
		p.retireFlows()
	}
	if len(p.lingering) > 0 {
		p.lingering.flush(p.recordTime(0))
	}
	batch, p.expiring = p.expiring, nil
	return batch
}

// liveFlows counts TCP flows admitted to the reassembly table that have not
// closed. Worker pools share their coordinator's counter.
func (p *TrafficPool) liveFlows() *atomic.Int64 {
	if p.owner != nil {
		return &p.owner.openFlows
	}
	return &p.openFlows
}

// OpenFlows returns the number of TCP flows admitted to the reassembly table
// that have not closed. It does not block and is safe for concurrent use.
func (p *TrafficPool) OpenFlows() int64 {
	if p == nil {
		return 0
	}
	return p.liveFlows().Load()
}

// LingeringCount returns the number of FIN-closed TCP flows currently awaiting
// their final ACK or grace-period expiry in the default heap.
func (p *TrafficPool) LingeringCount() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.lingering)
}

// ReplayRecordDomains returns the number of non-default capture domains with
// pending FIN-closed TCP flow records.
func (p *TrafficPool) ReplayRecordDomains() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.replayRecords)
}
