package pcaputil

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yaklang/shark/internal/codec"
)

// TrafficFrame is a tcp frame
type TrafficFrame struct {
	evidence   captureEvidence
	Timestamp  time.Time
	Connection *TrafficConnection
	ConnHash   string // connection local -> remote
	Payload    []byte
	Seq        uint32
	Done       bool
}

// PacketReferences identifies the source packets of an arrived frame. Reassembled
// aggregate callbacks do not promise per-byte provenance; use arrived frames
// when persisting ordered chunks with exact contributing packet references.
func (f *TrafficFrame) PacketReferences() []PacketReference {
	if len(f.evidence.refs) > 0 {
		return append([]PacketReference(nil), f.evidence.refs...)
	}
	if f.evidence.Ref.Number == 0 {
		return nil
	}
	return []PacketReference{f.evidence.Ref}
}

// TrafficFlow is a tcp flow
// lifecycle is created -> data-feeding -> closed(fin/rst/timeout)
// OnFrame: frame -> flow -> connection
// OnClosed: reason(fin/rst/timeout) -> flow
// OnCreated: flow created
type TrafficFlow struct {
	flowEntry
	conns                  [2]TrafficConnection
	addrs                  [2]net.TCPAddr // client, server
	ipBytes                [2][16]byte    // backing arrays of addrs[i].IP
	binState               *binFlow
	opening                *tcpOpening
	http                   atomic.Pointer[trafficFlowHTTP]
	key                    flowKey
	frameMu                sync.Mutex
	closed                 atomic.Bool
	ClientConn             *TrafficConnection
	pool                   *TrafficPool
	ServerConn             *TrafficConnection
	onDataFrameArrived     func(*TrafficFlow, *TrafficConnection, *TrafficFrame)
	onDataFrameReassembled func(*TrafficFlow, *TrafficConnection, *TrafficFrame)
	onCloseHandler         func(reason TrafficFlowCloseReason, frame *TrafficFlow)
	closeNotified          atomic.Bool
	Hash                   string
	HardwareSrcMac         string
	HardwareDstMac         string
	frame                  *TrafficFrame // reassembled chunk being accumulated
	firstSeen, lastSeen    int64         // capture timestamps in Unix nanoseconds
	streamCapacity         int
	Index                  uint64
	reassemblyIncomplete   bool
	IsHalfOpen             bool
	IsIpv6                 bool
	IsEthernetLinkLayer    bool
	IsIpv4                 bool
	vlan                   uint16 // outermost 802.1Q ID
	recordIndex            int    // one-based heap position, zero when no FIN record is pending
	recordDue              int64
}

// HTTP pairing state exists only for flows recognized by WithHTTPFlow.
type trafficFlowHTTP struct {
	mu        sync.Mutex
	wg        sync.WaitGroup
	started   sync.Once
	requests  []*http.Request
	responses []stashedResponse
}

// The capture time is resolved when the response is stashed: its stream offset
// may be gone by the time the matching request arrives.
type stashedResponse struct {
	*http.Response
	time time.Time
}

func (t *TrafficFlow) httpState() *trafficFlowHTTP {
	if h := t.http.Load(); h != nil {
		return h
	}
	t.http.CompareAndSwap(nil, &trafficFlowHTTP{})
	return t.http.Load()
}

func shift[T any](items *[]T) T {
	var v T
	if len(*items) > 0 {
		v = (*items)[0]
		clear((*items)[:1])
		*items = (*items)[1:]
	}
	return v
}

// CaptureDomain separates equal endpoint tuples on distinct capture interfaces
// and encapsulations. The returned value does not retain the pooled flow.
func (t *TrafficFlow) CaptureDomain() CaptureDomain { return t.key.domain }

// HasPendingGaps reports undelivered out-of-order bytes/FIN/RST. Inspect this in
// the close callback before pooled connections are released.
func (t *TrafficFlow) HasPendingGaps() bool {
	return t.reassemblyIncomplete || len(t.ClientConn.waitGroup) > 0 || len(t.ServerConn.waitGroup) > 0 || t.ClientConn.resetPending || t.ServerConn.resetPending
}

// Context cancellation is shared by the capture; individual flow/direction
// state does not need a context tree or registration in its parent's map.
func (t *TrafficFlow) stopped() bool {
	return t.closed.Load() || t.pool == nil || t.pool.canceled()
}

func (t *TrafficFlow) IsClosed() bool {
	if t.pool == nil {
		// already released
		return true
	}

	if t.stopped() {
		t.triggerCloseEvent(TrafficFlowCloseReason_CTX_CANCEL)
		return true
	}
	if t.ServerConn.IsClosed() && t.ClientConn.IsClosed() {
		t.closed.Store(true)
		t.triggerCloseEvent(TrafficFlowCloseReason_FIN)
		return true
	}
	return false
}

func (t *TrafficFlow) ShiftFlow() (*http.Request, *http.Response) {
	h := t.http.Load()
	if h == nil {
		return nil, nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return shift(&h.requests), shift(&h.responses).Response
}

func (t *TrafficFlow) CanShiftHTTPFlow() bool {
	h := t.http.Load()
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.requests) > 0 || len(h.responses) > 0
}

func (t *TrafficFlow) AutoTriggerHTTPFlow(handle func(*TrafficFlow, *http.Request, *http.Response)) {
	h := t.httpState()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.requests) > 0 && len(h.responses) > 0 {
		req, stashed := shift(&h.requests), shift(&h.responses)
		rsp := stashed.Response
		rsp.Request = req
		if req != nil && !stashed.time.IsZero() {
			*req = *req.WithContext(context.WithValue(req.Context(), responseTimeKey{}, stashed.time))
		}

		handle(t, req, rsp)
	}
}

func (t *TrafficFlow) ForceShutdownConnection() {
	t.ServerConn.Close()
	t.ClientConn.Close()
	if h := t.http.Load(); h != nil {
		h.wg.Wait()
	}
}

func (t *TrafficFlow) String() string {
	return fmt.Sprintf("stream[%3d]: %v <-> %v", t.Index, t.ClientConn.local, t.ServerConn.local)
}

// flushFrame detaches the accumulated frame before callbacks so previously
// delivered frames are immutable and callbacks may close their flow.
func (t *TrafficFlow) flushFrame() {
	t.frameMu.Lock()
	var frame *TrafficFrame
	if t.frame != nil {
		frame, t.frame = t.frame, nil
		frame.Done = true
	}
	t.frameMu.Unlock()
	if frame != nil && t.onDataFrameReassembled != nil {
		t.onDataFrameReassembled(t, frame.Connection, frame)
	}
}

func (t *TrafficFlow) onFrame(frame *TrafficFrame) {
	if t.pool.captureConf != nil && t.pool.captureConf.binParser != nil {
		if t.binState == nil {
			t.binState = t.pool.captureConf.binParser.newFlow(t)
		}
		direction := 0
		if frame.Connection != t.ClientConn {
			direction = 1
		}
		t.binState.noteTCPProbeArrival(direction, frame.Timestamp)
		if len(frame.evidence.refs) > 0 {
			for _, ref := range frame.evidence.refs {
				t.binState.contributeCaptured(direction, len(frame.Payload), ref, frame.evidence)
			}
		} else {
			t.binState.contributeCaptured(direction, len(frame.Payload), frame.evidence.Ref, frame.evidence)
		}
		if frame.evidence.byteSourceKind != "" {
			t.binState.byteSource = frame.evidence.byteSourceKind
		}
		if len(frame.evidence.carrierLayers) > 0 {
			t.binState.captureCarriers = append([]string(nil), frame.evidence.carrierLayers...)
		}
		for _, parent := range frame.evidence.parents {
			t.binState.contributeCaptured(direction, len(frame.Payload), PacketReference{}, frame.evidence, parent)
		}
		t.binState.feed(direction, frame.Payload, frame.Timestamp)
	}
	// Arrived callbacks may retain frames. Do not give them packet-source storage
	// or the same object that is subsequently extended for a reassembled frame.
	if t.onDataFrameArrived != nil {
		arrived := *frame
		arrived.Payload = append([]byte(nil), frame.Payload...)
		t.onDataFrameArrived(t, frame.Connection, &arrived)
	}
	if t.onDataFrameReassembled == nil {
		return
	}
	t.frameMu.Lock()
	switchDirection := t.frame != nil && t.frame.Connection != frame.Connection
	t.frameMu.Unlock()
	if switchDirection {
		t.flushFrame()
	}
	payload, seq := frame.Payload, frame.Seq
	for len(payload) > 0 {
		t.frameMu.Lock()
		if t.closeNotified.Load() {
			t.frameMu.Unlock()
			return
		}
		if t.frame == nil {
			t.frame = &TrafficFrame{ConnHash: frame.ConnHash, Seq: seq, Timestamp: frame.Timestamp, Connection: frame.Connection}
			if t.pool.options.Stream && t.streamCapacity > 0 {
				t.frame.Payload = make([]byte, 0, t.streamCapacity)
			}
		}
		current := t.frame
		n := len(payload)
		limit := t.pool.options.MaxFrameBytes
		if t.pool.options.Stream && n > limit-len(current.Payload) {
			n = limit - len(current.Payload)
		}
		if need := len(current.Payload) + n; t.pool.options.Stream && need > cap(current.Payload) {
			// Grow geometrically up to the chunk limit. Ordinary append growth
			// repeatedly copies large chunks and can overshoot the configured size.
			capacity := cap(current.Payload) * 2
			if capacity < need {
				capacity = need
			}
			if capacity > limit {
				capacity = limit
			}
			grown := make([]byte, len(current.Payload), capacity)
			copy(grown, current.Payload)
			current.Payload = grown
		}
		current.Payload = append(current.Payload, payload[:n]...)
		full := t.pool.options.Stream && len(current.Payload) >= limit
		if full {
			// A full chunk establishes the useful allocation size for this flow.
			// Later chunks need one allocation and no geometric growth/copying.
			t.streamCapacity = limit
		}
		t.frameMu.Unlock()
		payload, seq = payload[n:], seq+uint32(n)
		if full {
			t.flushFrame()
		}
	}
}

func (t *TrafficFlow) init(
	handle func(*TrafficFlow),
	onReassembledFrame []func(flow *TrafficFlow, conn *TrafficConnection, frame *TrafficFrame),
	onArrivedFrame []func(flow *TrafficFlow, conn *TrafficConnection, frame *TrafficFrame),
	onClose func(reason TrafficFlowCloseReason, flow *TrafficFlow),
) {
	if len(onReassembledFrame) > 0 {
		t.onDataFrameReassembled = func(flow *TrafficFlow, connection *TrafficConnection, frame *TrafficFrame) {
			for _, h := range onReassembledFrame {
				h(flow, connection, frame)
			}
		}
	}
	if len(onArrivedFrame) > 0 {
		t.onDataFrameArrived = func(flow *TrafficFlow, connection *TrafficConnection, frame *TrafficFrame) {
			for _, h := range onArrivedFrame {
				h(flow, connection, frame)
			}
		}
	}
	t.onCloseHandler = onClose
	if handle != nil {
		handle(t)
	}
}

type TrafficFlowCloseReason string

const (
	TrafficFlowCloseReason_FIN            TrafficFlowCloseReason = "fin"
	TrafficFlowCloseReason_RST            TrafficFlowCloseReason = "rst"
	TrafficFlowCloseReason_CTX_CANCEL     TrafficFlowCloseReason = "ctx-canceled"
	TrafficFlowCloseReason_INACTIVE       TrafficFlowCloseReason = "inactive"
	TrafficFlowCloseReason_RESOURCE_LIMIT TrafficFlowCloseReason = "resource-limit"
)

func (t *TrafficFlow) triggerCloseEvent(reason TrafficFlowCloseReason) {
	if !t.closeNotified.CompareAndSwap(false, true) {
		return
	}
	t.pool.liveFlows().Add(-1)
	if reason == TrafficFlowCloseReason_RESOURCE_LIMIT {
		// A refused future segment need not have entered the pending queue.
		// Publish the loss before protocol and user close observers run.
		t.reassemblyIncomplete = true
	}
	if t.binState != nil {
		t.binState.close(reason)
	}
	if reason == TrafficFlowCloseReason_RESOURCE_LIMIT {
		if t.pool.counters != nil {
			t.pool.counters.limits.Add(1)
		} else {
			t.pool.singleDiagnostics.limits.Add(1)
		}
		t.pool.reassemblyFailure("TCP stream closed by a reassembly resource limit")
	}
	t.flushFrame()
	if conf := t.pool.captureConf; conf != nil && conf.flowRecords != nil && len(conf.flowRecords.handlers) > 0 {
		t.closeRecord(reason)
	}
	if t.onCloseHandler != nil {
		t.onCloseHandler(reason, t)
	}
}

// Release detaches a flow from its pool. The flow and its connections must not
// be used afterwards. Call outside pool callbacks.
func (t *TrafficFlow) Release() {
	p := t.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	t.finishRecord()
	t.discardOpening()
	if t.closeNotified.CompareAndSwap(false, true) {
		t.pool.liveFlows().Add(-1)
	}
	if t.binState != nil {
		t.binState.close(TrafficFlowCloseReason_CTX_CANCEL)
		t.binState = nil
	}
	t.pool.flowCache.Remove(t.key)
	t.ClientConn.Release()
	t.ServerConn.Release()
	*t = TrafficFlow{}
}

func (t *TrafficFlow) onCloseFlow(h func(reason TrafficFlowCloseReason, frame *TrafficFlow)) {
	t.onCloseHandler = h
}

func (t *TrafficFlow) StashHTTPRequest(req *http.Request) {
	h := t.httpState()
	h.mu.Lock()
	defer h.mu.Unlock()
	if offset, _ := req.Context().Value(requestOffsetKey{}).(int); offset > 0 {
		*req = *req.WithContext(context.WithValue(req.Context(), requestTimeKey{}, t.GetHTTPRequestConnection().timestamps.at(offset)))
	}
	h.requests = append(h.requests, req)
}

func (t *TrafficFlow) StashHTTPResponse(rsp *http.Response) {
	h := t.httpState()
	h.mu.Lock()
	defer h.mu.Unlock()
	stashed := stashedResponse{Response: rsp}
	if rsp != nil && rsp.Header.Get(tsconst) != "" {
		if conn := t.GetHTTPResponseConnection(); conn != nil {
			stashed.time = conn.timestamps.at(codec.Atoi(rsp.Header.Get(tsconst)))
		}
		rsp.Header.Del(tsconst)
	}
	h.responses = append(h.responses, stashed)
}

func (t *TrafficFlow) GetHTTPRequestConnection() *TrafficConnection {
	if !t.ClientConn.IsMarkedAsHttpPacket() {
		return nil
	}
	if t.ClientConn.IsHttpRequestConn() {
		return t.ClientConn
	}
	return t.ServerConn
}

func (t *TrafficFlow) GetHTTPResponseConnection() *TrafficConnection {
	if !t.ClientConn.IsMarkedAsHttpPacket() {
		return nil
	}
	if t.ClientConn.IsHttpRequestConn() {
		return t.ServerConn
	}
	return t.ClientConn
}

func (t *TrafficFlow) Close() { t.closeWithReason(TrafficFlowCloseReason_RST) }

func (t *TrafficFlow) closeWithReason(reason TrafficFlowCloseReason) {
	t.closed.Store(true)
	t.ServerConn.Close()
	t.ClientConn.Close()
	t.triggerCloseEvent(reason)
}
