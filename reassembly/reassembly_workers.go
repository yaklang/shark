package reassembly

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// TCPReassemblyStats separates queue accounting from TCP stream completeness.
// ProcessedPackets counts attempted packets; success also requires Err()==nil.
type TCPReassemblyStats struct {
	CaptureAccountingAvailable                          bool
	CapturedPackets, CapturedBytes                      uint64 // all read packets, before protocol analysis; excludes file record headers
	AccountingAvailable                                 bool
	Workers                                             int
	AcceptedPackets, ProcessedPackets, RejectedPackets  uint64
	DeliveredBytes, CallbackPanics, ResourceLimitEvents uint64
	DecodeErrors, TruncatedCaptures                     uint64
	InvalidSegments                                     uint64
	UnreassembledBytes, UnreassembledSegments           uint64
	BackpressureEvents                                  uint64
	BackpressureTime                                    time.Duration
	QueueBufferBytes                                    int64 // configured payload arena capacity, excluding metadata
	QueuePacketCapacity                                 int
	Devices                                             []TCPDeviceCaptureStats
}

type TCPDeviceCaptureStats struct {
	Device                              string
	Received, Dropped, InterfaceDropped int
	Available                           bool
	Error                               string
}

type reassemblyCounters struct {
	accepted, processed, rejected             atomic.Uint64
	delivered, panics, limits                 atomic.Uint64
	decodeErrors, truncated                   atomic.Uint64
	invalid                                   atomic.Uint64
	unreassembledBytes, unreassembledSegments atomic.Uint64
	blocked                                   atomic.Uint64
	blockedNS                                 atomic.Int64
}

// Shared only for connection admission and out-of-order reservations. Ordered
// payload processing does not contend on this lock.
type reassemblyBudget struct {
	mu                     sync.Mutex
	flows, bytes, segments int
	options                TCPReassemblyOptions
}

func (b *reassemblyBudget) reserveFlow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.flows >= b.options.MaxFlows {
		return false
	}
	b.flows++
	return true
}
func (b *reassemblyBudget) releaseFlows(n int) { b.mu.Lock(); b.flows -= n; b.mu.Unlock() }
func (b *reassemblyBudget) reserve(bytes, segments int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if bytes > b.options.MaxTotalPendingBytes-b.bytes || segments > b.options.MaxTotalPendingSegments-b.segments {
		return false
	}
	b.bytes += bytes
	b.segments += segments
	return true
}
func (b *reassemblyBudget) release(bytes, segments int) {
	b.mu.Lock()
	b.bytes -= bytes
	b.segments -= segments
	b.mu.Unlock()
}

// Decoded submissions own addresses and just the TCP fields consumed by the
// reassembler. Raw private capture paths move full decoding onto the worker.
type workerPacket struct {
	evidence                      CaptureEvidence
	captureLength, originalLength int
	data                          []byte
	ts                            time.Time
	link                          layers.LinkType
	raw                           bool
	key                           FlowKey
	src, dst                      [16]byte
	sport, dport                  uint16
	seq, ack                      uint32
	flags                         uint8
	macSrc, macDst                [6]byte
	ethernet                      bool
}

type workerBatch struct {
	fence   *sync.WaitGroup
	arena   []byte
	packets []workerPacket
	used    int
}

type tcpWorker struct {
	pool        *TrafficPool
	queue, free chan *workerBatch
	current     *workerBatch // dispatcher lock only
	submitted   uint64       // dispatcher lock only
	completed   atomic.Uint64
}

type tcpWorkers struct {
	mu              sync.Mutex // orders all submissions and queue closure
	closeOnce       sync.Once
	closed          bool
	root            *TrafficPool
	workers         []*tcpWorker
	budget          *reassemblyBudget
	stats           reassemblyCounters
	stop, timerDone chan struct{}
	wg              sync.WaitGroup
	errorMu         sync.Mutex
	err             error // first error, bounded even during a flood
	devices         []TCPDeviceCaptureStats
	lastSubmit      time.Time
}

func (p *TrafficPool) startWorkers() {
	if p.options.Workers <= 1 {
		return
	}
	d := &tcpWorkers{root: p, budget: &reassemblyBudget{options: p.options}, stop: make(chan struct{}), timerDone: make(chan struct{}), lastSubmit: time.Now()}
	opts := p.options
	opts.Workers = 1
	for i := 0; i < p.options.Workers; i++ {
		child := newTrafficPoolWithExpiry(context.WithoutCancel(p.ctx), opts, p.hooks, false)
		child.owner, child.parallel, child.counters = p, d, &reassemblyCounters{}
		child.liveSince = p.liveSince
		child.liveRecords.Store(p.liveRecords.Load())
		child.flowCache.budget = d.budget
		w := &tcpWorker{pool: child, queue: make(chan *workerBatch, opts.WorkerQueueDepth), free: make(chan *workerBatch, opts.WorkerQueueDepth+2)}
		for j := 0; j < opts.WorkerQueueDepth+2; j++ {
			w.free <- &workerBatch{arena: make([]byte, opts.WorkerBatchBytes), packets: make([]workerPacket, 0, opts.WorkerBatchPackets)}
		}
		d.workers = append(d.workers, w)
	}
	p.parallel = d
	for _, w := range d.workers {
		d.wg.Add(1)
		go d.run(w)
	}
	go d.flushLoop()
}

func (d *tcpWorkers) fail(err error) {
	d.errorMu.Lock()
	if d.err == nil {
		d.err = err
	}
	d.errorMu.Unlock()
}

func (p *TrafficPool) Err() error {
	if p.parallel == nil {
		if e := p.firstError.Load(); e != nil {
			return e.err
		}
		return nil
	}
	p.parallel.errorMu.Lock()
	defer p.parallel.errorMu.Unlock()
	return p.parallel.err
}

func (p *TrafficPool) Stats() TCPReassemblyStats {
	d := p.parallel
	if d == nil {
		p.deviceStatsMu.Lock()
		devices := append([]TCPDeviceCaptureStats(nil), p.singleDevices...)
		p.deviceStatsMu.Unlock()
		return TCPReassemblyStats{Workers: 1, CaptureAccountingAvailable: p.captureAccountingAvailable, CapturedPackets: p.capturedPackets.Load(), CapturedBytes: p.capturedBytes.Load(), UnreassembledBytes: p.singleUnreassembledBytes.Load(), UnreassembledSegments: p.singleUnreassembledSegments.Load(), Devices: devices,
			InvalidSegments: p.singleDiagnostics.invalid.Load(), DecodeErrors: p.singleDiagnostics.decodeErrors.Load(), CallbackPanics: p.singleDiagnostics.panics.Load(), ResourceLimitEvents: p.singleDiagnostics.limits.Load(), TruncatedCaptures: p.singleDiagnostics.truncated.Load()}
	}
	s := TCPReassemblyStats{Workers: len(d.workers), AcceptedPackets: d.stats.accepted.Load(), ProcessedPackets: d.stats.processed.Load(), RejectedPackets: d.stats.rejected.Load(), BackpressureEvents: d.stats.blocked.Load(), BackpressureTime: time.Duration(d.stats.blockedNS.Load()), QueueBufferBytes: int64(len(d.workers) * (d.root.options.WorkerQueueDepth + 2) * d.root.options.WorkerBatchBytes)}
	s.AccountingAvailable = true
	s.CaptureAccountingAvailable, s.CapturedPackets, s.CapturedBytes = p.captureAccountingAvailable, p.capturedPackets.Load(), p.capturedBytes.Load()
	s.QueuePacketCapacity = len(d.workers) * (d.root.options.WorkerQueueDepth + 2) * d.root.options.WorkerBatchPackets
	s.TruncatedCaptures = d.stats.truncated.Load()
	s.DecodeErrors = d.stats.decodeErrors.Load()
	s.InvalidSegments = d.stats.invalid.Load()
	s.CallbackPanics = d.stats.panics.Load()
	for _, w := range d.workers {
		c := w.pool.counters
		s.DeliveredBytes += c.delivered.Load()
		s.CallbackPanics += c.panics.Load()
		s.DecodeErrors += c.decodeErrors.Load()
		s.InvalidSegments += c.invalid.Load()
		s.ResourceLimitEvents += c.limits.Load()
		s.UnreassembledBytes += c.unreassembledBytes.Load()
		s.UnreassembledSegments += c.unreassembledSegments.Load()
	}
	d.errorMu.Lock()
	s.Devices = append([]TCPDeviceCaptureStats(nil), d.devices...)
	d.errorMu.Unlock()
	return s
}

func workerHash(k FlowKey) uint64 {
	a, b := k.Src, k.Dst
	x := binary.LittleEndian.Uint64(a[:8]) ^ binary.LittleEndian.Uint64(a[8:])
	x ^= binary.LittleEndian.Uint64(b[:8])*0x9e3779b97f4a7c15 ^ binary.LittleEndian.Uint64(b[8:])
	x ^= uint64(k.SrcPort)<<32 | uint64(k.DstPort)
	if k.IPv6 {
		x ^= 0x9e3779b97f4a7c15
	}
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	return x ^ x>>31
}

func (d *tcpWorkers) submit(packet workerPacket) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		d.stats.rejected.Add(1)
		d.fail(fmt.Errorf("TCP packet rejected after cancellation or queue closure"))
		return
	}
	if len(packet.data) > d.root.options.WorkerBatchBytes {
		d.stats.rejected.Add(1)
		d.fail(fmt.Errorf("TCP packet size %d exceeds worker batch byte limit %d", len(packet.data), d.root.options.WorkerBatchBytes))
		return
	}
	w := d.workers[workerHash(packet.key)%uint64(len(d.workers))]
	if w.current != nil && (len(w.current.packets) == cap(w.current.packets) || len(packet.data) > len(w.current.arena)-w.current.used) {
		d.publish(w)
	}
	if w.current == nil {
		w.current = <-w.free
	}
	b := w.current
	n := copy(b.arena[b.used:], packet.data)
	packet.data = b.arena[b.used : b.used+n : b.used+n]
	b.used += n
	b.packets = append(b.packets, packet)
	w.submitted++
	d.stats.accepted.Add(1)
	if len(b.packets) == cap(b.packets) || b.used == len(b.arena) {
		d.publish(w)
	}
}

func (d *tcpWorkers) submitLayers(eth *layers.Ethernet, network gopacket.SerializableLayer, tcp *layers.TCP, tss []time.Time, evidence ...CaptureEvidence) {
	if tcp == nil {
		return
	}
	var srcIP, dstIP net.IP
	var ipv6 bool
	switch ip := network.(type) {
	case *layers.IPv4:
		srcIP, dstIP = ip.SrcIP, ip.DstIP
	case *layers.IPv6:
		srcIP, dstIP, ipv6 = ip.SrcIP, ip.DstIP, true
	default:
		return
	}
	key, ok := makeFlowKey(srcIP, dstIP, uint16(tcp.SrcPort), uint16(tcp.DstPort), ipv6)
	if !ok {
		return
	}
	var ts time.Time
	if len(tss) > 0 {
		ts = tss[0]
	}
	if ts.IsZero() {
		ts = time.Now()
	}
	src, _ := netip.AddrFromSlice(srcIP)
	dst, _ := netip.AddrFromSlice(dstIP)
	r := workerPacket{data: tcp.Payload, ts: ts, key: key, src: src.As16(), dst: dst.As16(), sport: uint16(tcp.SrcPort), dport: uint16(tcp.DstPort), seq: tcp.Seq, ack: tcp.Ack}
	if len(evidence) > 0 {
		r.evidence = evidence[0]
		r.key.Domain = evidence[0].Ref.Domain
	}
	if tcp.SYN {
		r.flags |= 1
	}
	if tcp.ACK {
		r.flags |= 2
	}
	if tcp.FIN {
		r.flags |= 4
	}
	if tcp.RST {
		r.flags |= 8
	}
	if eth != nil {
		r.ethernet = true
		copy(r.macSrc[:], eth.SrcMAC)
		copy(r.macDst[:], eth.DstMAC)
	}
	d.submit(r)
}

func (d *tcpWorkers) recordDeviceStats(s TCPDeviceCaptureStats) {
	d.errorMu.Lock()
	d.devices = append(d.devices, s)
	d.errorMu.Unlock()
	if !s.Available {
		d.fail(fmt.Errorf("pcap final drop statistics unavailable: %s", s.Error))
	} else if s.Dropped > 0 || s.InterfaceDropped > 0 {
		d.fail(fmt.Errorf("pcap dropped packets: capture=%d interface=%d", s.Dropped, s.InterfaceDropped))
	}
}

func (d *tcpWorkers) publish(w *tcpWorker) {
	if w.current == nil || len(w.current.packets) == 0 {
		return
	}
	b := w.current
	w.current = nil
	d.lastSubmit = time.Now()
	select {
	case w.queue <- b:
	default:
		start := time.Now()
		d.stats.blocked.Add(1)
		w.queue <- b // backpressure: never drop or process out of order
		d.stats.blockedNS.Add(int64(time.Since(start)))
	}
}

func (d *tcpWorkers) flushLoop() {
	defer close(d.timerDone)
	t := time.NewTicker(d.root.options.WorkerFlushInterval)
	defer t.Stop()
	interval := min(100*time.Millisecond, d.root.options.IdleTimeout/2)
	var nextExpiry time.Time
	batch := recordBatch{}
	for {
		var now time.Time
		select {
		case <-d.stop:
			return
		case now = <-t.C:
		}
		d.mu.Lock()
		for _, w := range d.workers {
			d.publish(w)
		}
		if !d.root.options.captureReplay && !now.Before(nextExpiry) {
			nextExpiry = now.Add(interval)
			batch = d.expire(batch)
		}
		d.mu.Unlock()
		if len(batch) != 0 {
			batch = batch.emit(d.root.liveRecords.Load())
		}
	}
}

// expire retires idle flows and collects FIN records past their grace period
// on live capture, as the single pool's expiry ticker does. Called with d.mu
// held.
func (d *tcpWorkers) expire(batch recordBatch) recordBatch {
	// Expiry during a backlog would mistake scheduling delay for TCP idle
	// time. Only expire when all accepted packets have completed.
	idle := d.stats.accepted.Load() == d.stats.processed.Load() && time.Since(d.lastSubmit) >= d.root.options.IdleTimeout
	for _, w := range d.workers {
		// A worker with queued packets may still hold a flow's final ACK.
		if (!idle && !w.pool.hasLingering.Load()) || w.submitted != w.completed.Load() {
			continue
		}
		batch = w.pool.expireLive(batch, idle)
	}
	return batch
}

func (d *tcpWorkers) run(w *tcpWorker) {
	defer d.wg.Done()
	for b := range w.queue {
		if b.fence != nil {
			b.fence.Done()
			continue
		}
		for i := range b.packets {
			func() {
				defer func() {
					if err := recover(); err != nil {
						w.pool.notePanic(err)
					}
				}()
				r := &b.packets[i]
				if r.raw {
					ci := gopacket.CaptureInfo{Timestamp: r.ts, CaptureLength: r.captureLength, Length: r.originalLength, InterfaceIndex: r.evidence.Ref.Domain.Interface}
					if ci.Length == 0 {
						ci.CaptureLength, ci.Length = len(r.data), len(r.data)
					}
					if handler := w.pool.hooks.WorkerPacketHandler; handler != nil {
						handler(w.pool.ctx, w.pool, r.data, ci, r.link, r.evidence)
					}
				} else {
					tcp := layers.TCP{SrcPort: layers.TCPPort(r.sport), DstPort: layers.TCPPort(r.dport), Seq: r.seq, Ack: r.ack, SYN: r.flags&1 != 0, ACK: r.flags&2 != 0, FIN: r.flags&4 != 0, RST: r.flags&8 != 0}
					tcp.Payload = r.data
					var network gopacket.SerializableLayer = &layers.IPv4{SrcIP: net.IP(r.src[:]), DstIP: net.IP(r.dst[:])}
					if r.key.IPv6 {
						network = &layers.IPv6{SrcIP: net.IP(r.src[:]), DstIP: net.IP(r.dst[:])}
					}
					var eth *layers.Ethernet
					if r.ethernet {
						eth = &layers.Ethernet{SrcMAC: net.HardwareAddr(r.macSrc[:]), DstMAC: net.HardwareAddr(r.macDst[:])}
					}
					w.pool.feedEvidence(eth, network, &tcp, r.evidence, r.ts)
				}
			}()
		}
		count := uint64(len(b.packets))
		w.completed.Add(count)
		d.stats.processed.Add(count)
		clear(b.packets)
		b.packets = b.packets[:0]
		b.used = 0
		w.free <- b
	}
	func() {
		defer func() {
			if err := recover(); err != nil {
				w.pool.notePanic(err)
			}
		}()
		w.pool.Close()
	}()
	// Caller-retained flows must not retain the capture's reusable arenas.
	for len(w.free) > 0 {
		b := <-w.free
		b.arena = nil
		b.packets = nil
	}
}

// synchronizeProtocolContext completes earlier TCP submissions before the
// capture reader decodes a UDP packet which can depend on their negotiated
// state (for example RTSP SETUP or SIP SDP). It does not close or expire flows.
// Worker-side decoding never waits on its own queue.
func (p *TrafficPool) synchronizeProtocolContext() {
	if p.parallel == nil || p.owner != nil {
		return
	}
	d := p.parallel
	d.mu.Lock()
	if d.closed || d.stats.accepted.Load() == d.stats.processed.Load() {
		d.mu.Unlock()
		return
	}
	var finished sync.WaitGroup
	barrier := &workerBatch{fence: &finished}
	for _, w := range d.workers {
		if w.submitted == w.completed.Load() {
			continue
		}
		d.publish(w)
		finished.Add(1)
		w.queue <- barrier
	}
	d.mu.Unlock()
	finished.Wait()
}

func (d *tcpWorkers) close() {
	d.closeOnce.Do(func() {
		close(d.stop)
		<-d.timerDone
		d.mu.Lock()
		d.closed = true
		for _, w := range d.workers {
			d.publish(w)
			close(w.queue)
		}
		d.mu.Unlock()
		d.wg.Wait()
	})
}

func (p *TrafficPool) notePanic(value any) {
	if p.parallel == nil {
		p.singleDiagnostics.panics.Add(1)
		// AllowIncomplete tolerates missing input, not failed observers.
		p.firstError.CompareAndSwap(nil, &reassemblyError{err: fmt.Errorf("TCP callback panic: %v", value)})
		return
	}
	if p.counters == nil {
		p.parallel.stats.panics.Add(1)
	} else {
		p.counters.panics.Add(1)
	}
	p.parallel.fail(fmt.Errorf("TCP worker callback panic: %v", value))
}

func (d *tcpWorkers) checkTruncation(ci gopacket.CaptureInfo) {
	if ci.CaptureLength < ci.Length {
		d.stats.truncated.Add(1)
		d.root.reassemblyFailure(fmt.Sprintf("capture contains truncated packets (captured %d of %d bytes)", ci.CaptureLength, ci.Length))
	}
}

func (p *TrafficPool) reservePending(bytes, segments int) bool {
	if p.owner != nil {
		if !p.parallel.budget.reserve(bytes, segments) {
			return false
		}
	} else if bytes > p.options.MaxTotalPendingBytes-p.pendingBytes || segments > p.options.MaxTotalPendingSegments-p.pendingSegments {
		return false
	}
	p.pendingBytes += bytes
	p.pendingSegments += segments
	return true
}
func (p *TrafficPool) releasePending(bytes, segments int) {
	p.pendingBytes -= bytes
	p.pendingSegments -= segments
	if p.owner != nil {
		p.parallel.budget.release(bytes, segments)
	}
}
