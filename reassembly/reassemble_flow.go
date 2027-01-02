package reassembly

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark/flowrecord"
	"github.com/yaklang/shark/internal/codec"
)

// TrafficFrame is a tcp frame
type TrafficFrame struct {
	evidence   CaptureEvidence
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
// Evidence returns the frame's owned capture provenance.
func (f *TrafficFrame) Evidence() CaptureEvidence { return f.evidence }

func (f *TrafficFrame) PacketReferences() []PacketReference {
	if len(f.evidence.Refs) > 0 {
		return append([]PacketReference(nil), f.evidence.Refs...)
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
	session                StreamSession
	opening                *tcpOpening
	http                   atomic.Pointer[trafficFlowHTTP]
	key                    FlowKey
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
func (t *TrafficFlow) CaptureDomain() CaptureDomain { return t.key.Domain }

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
	if frame != nil {
		if t.onDataFrameReassembled != nil {
			t.onDataFrameReassembled(t, frame.Connection, frame)
		} else if h := t.pool.hooks.OnFrameReassembled; h != nil {
			h(t, frame.Connection, frame)
		}
	}
}

func (t *TrafficFlow) onFrame(frame *TrafficFrame) {
	if session := t.ensureSession(); session != nil {
		direction := 0
		if frame.Connection != t.ClientConn {
			direction = 1
		}
		session.Frame(direction, frame)
	}
	// Arrived callbacks may retain frames. Do not give them packet-source storage
	// or the same object that is subsequently extended for a reassembled frame.
	if t.onDataFrameArrived != nil {
		arrived := *frame
		arrived.Payload = append([]byte(nil), frame.Payload...)
		t.onDataFrameArrived(t, frame.Connection, &arrived)
	} else if h := t.pool.hooks.OnFrameArrived; h != nil {
		arrived := *frame
		arrived.Payload = append([]byte(nil), frame.Payload...)
		h(t, frame.Connection, &arrived)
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
	onReassembledFrame func(flow *TrafficFlow, conn *TrafficConnection, frame *TrafficFrame),
	onArrivedFrame func(flow *TrafficFlow, conn *TrafficConnection, frame *TrafficFrame),
	onClose func(reason TrafficFlowCloseReason, flow *TrafficFlow),
) {
	t.onDataFrameReassembled = onReassembledFrame
	t.onDataFrameArrived = onArrivedFrame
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
	if t.session != nil {
		t.session.Close(reason)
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
	if recorder := t.pool.liveRecords.Load(); recorder != nil && recorder.HasHandlers() {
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
	if t.session != nil {
		t.session.Close(TrafficFlowCloseReason_CTX_CANCEL)
		t.session = nil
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

// ensureSession lazily creates the L7 stream session for this flow.
func (t *TrafficFlow) ensureSession() StreamSession {
	if t == nil || t.pool == nil {
		return nil
	}
	if t.session == nil {
		if hook := t.pool.hooks.NewStreamSession; hook != nil {
			t.session = hook(t)
		}
	}
	return t.session
}

func (t *TrafficFlow) tcpRecord(reason TrafficFlowCloseReason) *FlowRecord {
	if t == nil || t.ClientConn == nil || t.ServerConn == nil {
		return nil
	}
	c, s := t.ClientConn, t.ServerConn
	src, ok1 := netip.AddrFromSlice(c.local.IP)
	dst, ok2 := netip.AddrFromSlice(s.local.IP)
	if !ok1 || !ok2 {
		return nil
	}
	src, dst = src.Unmap(), dst.Unmap()
	rec := &FlowRecord{
		CommunityID: flowrecord.CommunityID(layers.IPProtocolTCP, src, dst, uint16(c.local.Port), uint16(s.local.Port)),
		Transport:   "tcp",
		SrcIP:       src.String(),
		DstIP:       dst.String(),
		SrcPort:     uint16(c.local.Port),
		DstPort:     uint16(s.local.Port),
		VLAN:        t.vlan,
		FirstSeenNs: t.firstSeen,
		LastSeenNs:  t.lastSeen,
		Packets:     [2]uint64{c.packets, s.packets},
		Bytes:       [2]uint64{c.bytes, s.bytes},
		TCPFlags:    [2]uint8{c.tcpFlags, s.tcpFlags},
		CloseReason: string(reason),
	}
	if t.session != nil {
		rec.ApplicationProtocol = t.session.ApplicationProtocol()
	}
	return rec
}

// Pool returns the owning reassembly pool.
func (t *TrafficFlow) Pool() *TrafficPool {
	if t == nil {
		return nil
	}
	return t.pool
}

// Stream returns the readable stream buffer for a connection.
func (c *TrafficConnection) Stream() *TCPStreamBuffer {
	if c == nil {
		return nil
	}
	if c.stream == nil {
		return nil
	}
	return (*TCPStreamBuffer)(c.stream)
}

// StreamCount returns bytes consumed from the readable stream buffer.
func (c *TrafficConnection) StreamCount() int {
	if c == nil || c.stream == nil {
		return 0
	}
	return c.stream.Count()
}

// TimestampAt returns the capture timestamp for byte offset.
func (c *TrafficConnection) TimestampAt(offset int) time.Time {
	if c == nil || c.timestamps == nil {
		return time.Time{}
	}
	return c.timestamps.at(offset)
}

// PendingBytes returns currently buffered out-of-order payload bytes.
func (c *TrafficConnection) PendingBytes() int {
	if c == nil {
		return 0
	}
	return c.pendingBytes
}

// PendingSegments returns the number of buffered out-of-order segments.
func (c *TrafficConnection) PendingSegments() int {
	if c == nil {
		return 0
	}
	return len(c.waitGroup)
}

// SequenceState returns the initial and next expected sequence numbers.
func (c *TrafficConnection) SequenceState() (isn, next uint32) {
	if c == nil {
		return 0, 0
	}
	return c.isn, c.nextSeq
}

// ReassemblyIncomplete reports whether this flow observed an invalid or
// unfilled sequence condition.
func (t *TrafficFlow) ReassemblyIncomplete() bool {
	return t != nil && t.reassemblyIncomplete
}

// HTTPWGAdd adjusts the pending HTTP reader wait group.
func (t *TrafficFlow) HTTPWGAdd(delta int) { t.httpState().wg.Add(delta) }

// HTTPWGDone marks one HTTP reader complete.
func (t *TrafficFlow) HTTPWGDone() { t.httpState().wg.Done() }

// HTTPOnceDo runs fn once for HTTP stream startup.
func (t *TrafficFlow) HTTPOnceDo(fn func()) { t.httpState().started.Do(fn) }
