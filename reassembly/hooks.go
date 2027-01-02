package reassembly

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark/flowrecord"
	"github.com/yaklang/shark/pcapio"
)

// Public capture provenance aliases.
type (
	CaptureDomain    = pcapio.CaptureDomain
	PacketReference  = pcapio.PacketReference
	ByteSource       = pcapio.ByteSource
	CaptureEvidence  = pcapio.CaptureEvidence
	FlowRecord       = flowrecord.FlowRecord
	FlowRecordLimits = flowrecord.FlowRecordLimits
)

// StreamSession is the narrow per-flow L7 session slot. Ordered bytes are
// delivered in TCP order; gap closure and close notifications let the session
// finalize diagnostics without making reassembly depend on any dissector.
type StreamSession interface {
	Frame(direction int, frame *TrafficFrame)
	Incomplete(direction int, reason string, pendingBytes int, timestamp time.Time)
	Close(reason TrafficFlowCloseReason)
	ApplicationProtocol() string
}

// PoolHooks contains pure-data callbacks and integration slots for a pool.
// Hooks are installed before packets are fed; callbacks share the pool's
// serialization guarantees.
type PoolHooks struct {
	OnFlowCreated       func(*TrafficFlow)
	OnFlowClosed        func(TrafficFlowCloseReason, *TrafficFlow)
	OnFlowPacket        func(*TrafficFlow, *TrafficConnection, []PacketReference, time.Time)
	OnFrameArrived      func(*TrafficFlow, *TrafficConnection, *TrafficFrame)
	OnFrameReassembled  func(*TrafficFlow, *TrafficConnection, *TrafficFrame)
	OnMalformedPacket   func(string)
	OnReassemblyStats   func(TCPReassemblyStats)
	OnHTTPFlow          func(*TrafficFlow, *http.Request, *http.Response)
	FlowRecorder        *flowrecord.Recorder
	NewStreamSession    func(*TrafficFlow) StreamSession
	WorkerPacketHandler func(context.Context, *TrafficPool, []byte, gopacket.CaptureInfo, layers.LinkType, CaptureEvidence)
	WaitGroup           *sync.WaitGroup
}

// SetHooks installs the integration hooks before feeding begins.
func (p *TrafficPool) SetHooks(hooks PoolHooks) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.hooks = hooks
	p.liveRecords.Store(hooks.FlowRecorder)
	for _, w := range p.childPoolsLocked() {
		w.hooks.FlowRecorder = hooks.FlowRecorder
		w.liveRecords.Store(hooks.FlowRecorder)
	}
	p.mu.Unlock()
}

// Hooks returns a copy of the currently installed hooks.
func (p *TrafficPool) Hooks() PoolHooks {
	if p == nil {
		return PoolHooks{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hooks
}

func (p *TrafficPool) SetOnFlowCreated(h func(*TrafficFlow)) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.hooks.OnFlowCreated = h
	if p.owner != nil || p.parallel == nil {
		// propagate below via children update
	}
	for _, w := range p.childPoolsLocked() {
		w.hooks.OnFlowCreated = h
	}
	p.mu.Unlock()
}

func (p *TrafficPool) SetOnFlowClosed(h func(TrafficFlowCloseReason, *TrafficFlow)) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.hooks.OnFlowClosed = h
	for _, w := range p.childPoolsLocked() {
		w.hooks.OnFlowClosed = h
	}
	p.mu.Unlock()
}

func (p *TrafficPool) SetOnFlowPacket(h func(*TrafficFlow, *TrafficConnection, []PacketReference, time.Time)) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.hooks.OnFlowPacket = h
	for _, w := range p.childPoolsLocked() {
		w.hooks.OnFlowPacket = h
	}
	p.mu.Unlock()
}

func (p *TrafficPool) SetOnHTTPFlow(h func(*TrafficFlow, *http.Request, *http.Response)) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.hooks.OnHTTPFlow = h
	for _, w := range p.childPoolsLocked() {
		w.hooks.OnHTTPFlow = h
	}
	p.mu.Unlock()
}

// AddFrameArrivedHandler appends an arrived-frame callback.
func (p *TrafficPool) AddFrameArrivedHandler(h func(*TrafficFlow, *TrafficConnection, *TrafficFrame)) {
	if p == nil || h == nil {
		return
	}
	p.mu.Lock()
	p.addFrameArrivedLocked(h)
	for _, w := range p.childPoolsLocked() {
		w.addFrameArrivedLocked(h)
	}
	p.mu.Unlock()
}

func (p *TrafficPool) addFrameArrivedLocked(h func(*TrafficFlow, *TrafficConnection, *TrafficFrame)) {
	prev := p.hooks.OnFrameArrived
	if prev == nil {
		p.hooks.OnFrameArrived = h
		return
	}
	p.hooks.OnFrameArrived = func(flow *TrafficFlow, conn *TrafficConnection, frame *TrafficFrame) {
		prev(flow, conn, frame)
		h(flow, conn, frame)
	}
}

// AddFrameReassembledHandler appends a reassembled-frame callback.
func (p *TrafficPool) AddFrameReassembledHandler(h func(*TrafficFlow, *TrafficConnection, *TrafficFrame)) {
	if p == nil || h == nil {
		return
	}
	p.mu.Lock()
	p.addFrameReassembledLocked(h)
	for _, w := range p.childPoolsLocked() {
		w.addFrameReassembledLocked(h)
	}
	p.mu.Unlock()
}

func (p *TrafficPool) addFrameReassembledLocked(h func(*TrafficFlow, *TrafficConnection, *TrafficFrame)) {
	prev := p.hooks.OnFrameReassembled
	if prev == nil {
		p.hooks.OnFrameReassembled = h
		return
	}
	p.hooks.OnFrameReassembled = func(flow *TrafficFlow, conn *TrafficConnection, frame *TrafficFrame) {
		prev(flow, conn, frame)
		h(flow, conn, frame)
	}
}

func (p *TrafficPool) childPoolsLocked() []*TrafficPool {
	if p == nil {
		return nil
	}
	var out []*TrafficPool
	if p.parallel != nil && p.owner == nil {
		for _, w := range p.parallel.workers {
			if w != nil && w.pool != nil {
				out = append(out, w.pool)
			}
		}
	}
	return out
}

// SetCaptureAccountingAvailable controls whether capture counts are exposed.
func (p *TrafficPool) SetCaptureAccountingAvailable(available bool) {
	if p != nil {
		p.captureAccountingAvailable = available
	}
}

// ObserveCaptureInfo accounts one capture record before decoding.
func (p *TrafficPool) ObserveCaptureInfo(size int, ci gopacket.CaptureInfo) {
	if p != nil {
		p.observeCaptureInfo(size, ci)
	}
}

// FeedEvidence feeds one decoded TCP packet with capture provenance.
func (p *TrafficPool) FeedEvidence(ethernet *layers.Ethernet, network gopacket.SerializableLayer, tcp *layers.TCP, evidence CaptureEvidence, ts ...time.Time) {
	if p != nil {
		p.feedEvidence(ethernet, network, tcp, evidence, ts...)
	}
}

// MalformedPacket accounts a malformed packet diagnostic.
func (p *TrafficPool) MalformedPacket(reason string) {
	if p != nil {
		p.malformedPacket(reason)
	}
}

// InvalidSegment accounts an invalid TCP segment diagnostic.
func (p *TrafficPool) InvalidSegment(reason string) {
	if p != nil {
		p.invalidSegment(reason)
	}
}

// NotePanic records a panic from a callback or decoder.
func (p *TrafficPool) NotePanic(value any) {
	if p != nil {
		p.notePanic(value)
	}
}

// SynchronizeProtocolContext completes earlier TCP submissions before decoding
// a cross-transport dependent datagram.
func (p *TrafficPool) SynchronizeProtocolContext() {
	if p != nil {
		p.synchronizeProtocolContext()
	}
}

// StartWorkers starts the configured TCP worker pool.
func (p *TrafficPool) StartWorkers() {
	if p != nil {
		p.startWorkers()
	}
}

// HasWorkers reports whether a multi-worker dispatcher is active.
func (p *TrafficPool) HasWorkers() bool {
	return p != nil && p.parallel != nil
}

// CanSubmitWorkers reports whether this pool is the root parallel dispatcher.
func (p *TrafficPool) CanSubmitWorkers() bool {
	return p != nil && p.parallel != nil && p.owner == nil
}

// SubmitRawPacket queues one raw capture record for worker-side decoding.
func (p *TrafficPool) SubmitRawPacket(raw []byte, ts time.Time, captureLength, originalLength int, link layers.LinkType, evidence CaptureEvidence, key FlowKey) {
	if !p.CanSubmitWorkers() {
		return
	}
	key.Domain = evidence.Ref.Domain
	p.parallel.submit(workerPacket{evidence: evidence, captureLength: captureLength, originalLength: originalLength, data: raw, ts: ts, link: link, raw: true, key: key})
}

// RecordDeviceStats records native device statistics on the worker dispatcher.
func (p *TrafficPool) RecordDeviceStats(s TCPDeviceCaptureStats) {
	if p == nil {
		return
	}
	if p.parallel != nil {
		p.parallel.recordDeviceStats(s)
		return
	}
	p.deviceStatsMu.Lock()
	p.singleDevices = append(p.singleDevices, s)
	p.deviceStatsMu.Unlock()
	if !s.Available {
		p.reassemblyFailure("pcap final drop statistics unavailable: " + s.Error)
	} else if s.Dropped > 0 || s.InterfaceDropped > 0 {
		p.reassemblyFailure(strings.TrimSpace(fmt.Sprintf("pcap dropped packets: capture=%d interface=%d", s.Dropped, s.InterfaceDropped)))
	}
}

func (p *TrafficPool) observeCapture(size int) {
	p.capturedPackets.Add(1)
	p.capturedBytes.Add(uint64(size))
}

func (p *TrafficPool) observeCaptureInfo(size int, ci gopacket.CaptureInfo) {
	p.observeCapture(size)
	if ci.CaptureLength >= ci.Length {
		return
	}
	if p.parallel != nil {
		p.parallel.checkTruncation(ci)
	} else {
		p.singleDiagnostics.truncated.Add(1)
		p.reassemblyFailure(fmt.Sprintf("capture contains truncated packets (captured %d of %d bytes)", ci.CaptureLength, ci.Length))
	}
}
