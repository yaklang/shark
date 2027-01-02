package reassembly

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark/flowrecord"
)

// FlowKey orders the two endpoints so both directions share one key. It
// holds no pointers besides the domain's encapsulation name.
type FlowKey struct {
	Domain  CaptureDomain
	Src     [16]byte // IPv4 in its IPv4-mapped form
	Dst     [16]byte
	SrcPort uint16
	DstPort uint16
	IPv6    bool
}

func makeFlowKey(srcIP, dstIP net.IP, srcPort, dstPort uint16, ipv6 bool) (FlowKey, bool) {
	return NewFlowKey(srcIP, dstIP, srcPort, dstPort, ipv6)
}

// NewFlowKey canonicalizes two endpoints into a bidirectional flow key.
func NewFlowKey(srcIP, dstIP net.IP, srcPort, dstPort uint16, ipv6 bool) (FlowKey, bool) {
	src, ok := netip.AddrFromSlice(srcIP)
	if !ok {
		return FlowKey{}, false
	}
	dst, ok := netip.AddrFromSlice(dstIP)
	if !ok {
		return FlowKey{}, false
	}
	k := FlowKey{Src: src.As16(), Dst: dst.As16(), SrcPort: srcPort, DstPort: dstPort, IPv6: ipv6}
	if c := bytes.Compare(k.Src[:], k.Dst[:]); c > 0 || c == 0 && k.SrcPort > k.DstPort {
		k.Src, k.Dst, k.SrcPort, k.DstPort = k.Dst, k.Src, k.DstPort, k.SrcPort
	}
	return k, true
}

type TrafficPool struct {
	captureAccountingAvailable                            bool // fixed before reader goroutines start
	capturedPackets, capturedBytes                        atomic.Uint64
	singleUnreassembledBytes, singleUnreassembledSegments atomic.Uint64
	// Default Feed is serialized. Optional workers preserve each flow's packet
	// order and invoke callbacks concurrently across flows. Callbacks must not
	// recursively call Feed, NewFlow or Close on this pool.
	mu                 sync.Mutex
	closeOnce          sync.Once
	options            TCPReassemblyOptions
	pendingBytes       int
	pendingSegments    int
	closed             bool
	ctx                context.Context
	done               <-chan struct{}
	hooks              PoolHooks
	liveRecords        atomic.Pointer[flowrecord.Recorder]
	liveSince          time.Time
	flowCache          *trafficFlowCache
	evidence           CaptureEvidence // the packet being fed
	macNames           map[[6]byte]string
	currentStreamIndex uint64
	openFlows          atomic.Int64 // see liveFlows
	lingering          recordHeap
	replayRecords      map[CaptureDomain]*recordHeap
	hasLingering       atomic.Bool
	expiring           recordBatch // non-nil only while collecting records under the expiry locks
	parallel           *tcpWorkers
	owner              *TrafficPool
	counters           *reassemblyCounters
	firstError         atomic.Pointer[reassemblyError]
	deviceStatsMu      sync.Mutex
	singleDevices      []TCPDeviceCaptureStats
	singleDiagnostics  reassemblyCounters
}

func NewTrafficPool(ctx context.Context) *TrafficPool {
	return NewTrafficPoolWithOptions(ctx, TCPReassemblyOptions{}, PoolHooks{})
}

// NewTrafficPoolWithHooks creates a pool with integration hooks installed.
func NewTrafficPoolWithHooks(ctx context.Context, hooks PoolHooks) *TrafficPool {
	return NewTrafficPoolWithOptions(ctx, TCPReassemblyOptions{}, hooks)
}

// NewTrafficPoolWithOptions creates a pool with explicit reassembly limits and
// hooks. Options are normalized before workers start.
func NewTrafficPoolWithOptions(ctx context.Context, options TCPReassemblyOptions, hooks PoolHooks) *TrafficPool {
	return newTrafficPoolWithExpiry(ctx, options, hooks, true)
}

func newTrafficPool(ctx context.Context, options TCPReassemblyOptions) *TrafficPool {
	return newTrafficPoolWithExpiry(ctx, options, PoolHooks{}, true)
}

func newTrafficPoolWithExpiry(ctx context.Context, options TCPReassemblyOptions, hooks PoolHooks, expiry bool) *TrafficPool {
	if ctx == nil {
		ctx = context.Background()
	}
	options, _ = options.normalized()
	if options.captureReplay || options.disableIdleExpiry {
		expiry = false
	}
	pool := &TrafficPool{ctx: ctx, done: ctx.Done(), options: options, hooks: hooks, liveSince: time.Now()}
	pool.liveRecords.Store(hooks.FlowRecorder)
	pool.flowCache = newTrafficFlowCache(options)
	pool.flowCache.checkExpiry = expiry
	if !expiry {
		close(pool.flowCache.done)
		return pool
	}
	go func() {
		defer close(pool.flowCache.done)
		interval := options.IdleTimeout / 2
		if interval > time.Second {
			interval = time.Second
		}
		if interval < time.Millisecond {
			interval = time.Millisecond
		}
		batch := recordBatch{}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-pool.flowCache.stop:
				return
			case <-ticker.C:
				batch = pool.expireLive(batch, true)
				if r := pool.liveRecords.Load(); r != nil {
					batch = batch.emit(r)
					r.Tick()
				}
			}
		}
	}()
	return pool
}

// Close flushes trailing frames, stops readers and expiry workers, and waits
// for HTTP parsing. Call it after feeding a standalone TrafficPool.
func (p *TrafficPool) Close() {
	p.closeOnce.Do(func() {
		if p.parallel != nil && p.owner == nil {
			p.parallel.close()
		}
		p.mu.Lock()
		defer func() { p.mu.Unlock(); p.flowCache.Close() }()
		p.closed = true
		p.lingering.flush(math.MaxInt64)
		for _, h := range p.replayRecords {
			h.flush(math.MaxInt64)
		}
		p.retireFlows()
		p.flowCache.ForEach(func(_ string, f *TrafficFlow) {
			p.finishFlow(f, TrafficFlowCloseReason_CTX_CANCEL)
		})
		if p.owner == nil {
			if recorder := p.hooks.FlowRecorder; recorder != nil {
				recorder.Close()
			}
			if statsHook := p.hooks.OnReassemblyStats; statsHook != nil {
				statsHook(p.Stats())
			}
		}
	})
}

func (p *TrafficPool) drainHTTP(f *TrafficFlow) {
	f.ForceShutdownConnection()
	f.ClientConn.discardPending()
	f.ServerConn.discardPending()
	if p.hooks.OnHTTPFlow != nil {
		for f.CanShiftHTTPFlow() {
			req, rsp := f.ShiftFlow()
			p.hooks.OnHTTPFlow(f, req, rsp)
		}
	}
}

func (p *TrafficPool) AddWaitGroupDelta(delta int) {
	if p != nil && p.hooks.WaitGroup != nil {
		p.hooks.WaitGroup.Add(delta)
	}
}

func (p *TrafficPool) Done() {
	if p != nil && p.hooks.WaitGroup != nil {
		p.hooks.WaitGroup.Done()
	}
}

func (p *TrafficPool) nextStream() uint64 {
	if p.owner != nil {
		return p.owner.nextStream()
	}
	return atomic.AddUint64(&p.currentStreamIndex, 1)
}

func (p *TrafficPool) canceled() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *TrafficPool) Feed(ethernetLayer *layers.Ethernet, networkLayer gopacket.SerializableLayer, tcp *layers.TCP, tss ...time.Time) {
	p.feedEvidence(ethernetLayer, networkLayer, tcp, CaptureEvidence{}, tss...)
}
func (p *TrafficPool) feedEvidence(ethernetLayer *layers.Ethernet, networkLayer gopacket.SerializableLayer, tcp *layers.TCP, evidence CaptureEvidence, tss ...time.Time) {
	if p.parallel != nil && p.owner == nil {
		p.parallel.submitLayers(ethernetLayer, networkLayer, tcp, tss, evidence)
		return
	}
	if tcp == nil {
		return
	}
	var srcIP, dstIP net.IP
	var ipv6 bool
	network := "tcp4"
	switch ip := networkLayer.(type) {
	case *layers.IPv4:
		srcIP, dstIP = ip.SrcIP, ip.DstIP
	case *layers.IPv6:
		srcIP, dstIP, ipv6, network = ip.SrcIP, ip.DstIP, true, "tcp6"
	default:
		return
	}
	key, valid := makeFlowKey(srcIP, dstIP, uint16(tcp.SrcPort), uint16(tcp.DstPort), ipv6)
	key.Domain = evidence.Ref.Domain
	if !valid {
		return
	}
	size, flags := ipLength(networkLayer, len(tcp.Contents)+len(tcp.Payload)), tcpFlagByte(tcp)
	var ts time.Time
	if len(tss) > 0 {
		ts = tss[0]
	}
	if ts.IsZero() && !p.options.captureReplay {
		ts = time.Now()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.canceled() {
		return
	}
	// Validate packet-local flags before touching the tuple cache. Otherwise an
	// invalid SYN can remove a completed flow or admit a new one, so late bytes
	// become a new session and the next legitimate SYN loses its initial cursor.
	if tcp.SYN && (tcp.FIN || tcp.RST) {
		p.invalidSegment("TCP SYN combined with FIN or RST")
		return
	}
	// A packet exactly at the deadline can still acknowledge the FIN.
	if h := p.recordHeap(key.Domain); h != nil && len(*h) > 0 {
		now := p.recordTime(ts.UnixNano())
		if (*h)[0].recordDue < now {
			h.flush(now - 1)
		}
		defer h.flush(now)
	}
	defer p.retireFlows()
	flow, ok := p.flowCache.GetAt(key, ts)
	var opening *tcpOpening
	var openingReverse bool
	defer func() {
		if opening != nil {
			p.releasePending(0, len(opening.observations))
		}
	}()
	if ok && tcp.SYN && !tcp.ACK && !flow.IsClosed() {
		old := flow.ServerConn
		if old == nil {
			old = flow.ClientConn
		}
		if flow.ClientConn.sentBy(srcIP, uint16(tcp.SrcPort)) {
			old = flow.ClientConn
		}
		if old.IsClosed() && old.synSeen && tcp.Seq != old.isn {
			// An asymmetric capture may never see the peer's FIN/RST. A new
			// opening SYN after this sender's accepted FIN cannot inherit the
			// previous generation's parser, even while its peer remains open.
			if flow.openingMatches(old, tcp) {
				opening, flow.opening = flow.opening, nil
			}
			p.finishFlow(flow, TrafficFlowCloseReason("new SYN after sender FIN"))
			p.flowCache.Remove(key)
			ok = false
		} else if flow.IsHalfOpen && !old.synSeen && (!old.initialed || tcp.Seq+1 != old.isn) {
			// A captured initial SYN after a midstream observation starts an
			// isolated generation. It must not inherit the old application state.
			// The exact delayed original SYN remains in its existing generation.
			p.finishFlow(flow, TrafficFlowCloseReason("new SYN after midstream observation"))
			p.flowCache.Remove(key)
			ok = false
		}
	}
	if ok && tcp.SYN && (!flow.IsClosed() || tcp.ACK && flow.opening != nil) {
		sender := flow.ServerConn
		if flow.ClientConn.sentBy(srcIP, uint16(tcp.SrcPort)) {
			sender = flow.ClientConn
		}
		confirmed, hold := flow.observeOpening(ethernetLayer, sender, tcp, evidence, ts, size)
		if hold {
			if confirmed == nil {
				return
			}
			opening, flow.opening, openingReverse = confirmed, nil, true
			p.finishFlow(flow, TrafficFlowCloseReason("new observed TCP handshake without prior close"))
			p.flowCache.Remove(key)
			ok = false
		}
	}
	if ok && flow.IsClosed() {
		p.drainHTTP(flow)
		conn := flow.ServerConn
		if flow.ClientConn.sentBy(srcIP, uint16(tcp.SrcPort)) {
			conn = flow.ClientConn
		}
		// An asymmetric capture can start its next generation at SYN-ACK.
		// Require a different observed sender ISN and a nonzero ACK; an exact
		// retransmission of the old SYN-ACK remains in the closed generation.
		freshSYNACK := tcp.SYN && tcp.ACK && tcp.Ack != 0 && conn.synSeen && tcp.Seq != conn.isn
		// A new SYN may immediately reuse a completed 4-tuple. Ignore late data.
		if !tcp.SYN || tcp.ACK && !freshSYNACK {
			// Observation is separate from admission. Final ACKs and late
			// retransmissions still belong to the retained closed generation,
			// but must never feed its application parser again.
			p.observeFlowPacket(flow, conn, evidence, ts, size, flags)
			if flow.recordIndex != 0 && tcp.ACK && !tcp.SYN && !tcp.FIN && !tcp.RST && len(tcp.Payload) == 0 {
				peer := conn.peer()
				if peer.lastFIN && tcp.Ack == peer.nextSeq && tcp.Seq == conn.nextSeq {
					flow.finishRecord()
				}
			}
			return
		}
		if flow.openingMatches(conn, tcp) {
			opening, flow.opening = flow.opening, nil
		}
		flow.finishRecord()
		flow.discardOpening()
		p.flowCache.Remove(key)
		ok = false
	}
	if !ok {
		if tcp.RST || (!tcp.SYN && len(tcp.Payload) == 0) {
			return
		}
		// The flow copies these packet-layer address bytes.
		src := &net.TCPAddr{IP: srcIP, Port: int(tcp.SrcPort)}
		dst := &net.TCPAddr{IP: dstIP, Port: int(tcp.DstPort)}
		if openingReverse {
			// The current packet confirms the reverse side of the held SYN.
			src, dst = dst, src
		}
		flow = p.newFlowWithAddrsAt(network, src, dst, evidence.Ref.Domain, ts)
		if flow == nil {
			return
		}
		flow.IsIpv4, flow.IsIpv6 = !ipv6, ipv6
		flow.vlan = evidence.VLAN
		flow.IsHalfOpen = !tcp.SYN || tcp.ACK
		if opening != nil {
			flow.IsHalfOpen = false
		}
		if ethernetLayer != nil {
			flow.IsEthernetLinkLayer = true
			if opening == nil {
				flow.HardwareSrcMac, flow.HardwareDstMac = p.macName(ethernetLayer.SrcMAC), p.macName(ethernetLayer.DstMAC)
			}
		}
		if opening != nil && opening.hardwareKnown {
			flow.IsEthernetLinkLayer = true
			flow.HardwareSrcMac, flow.HardwareDstMac = opening.hardwareSrc, opening.hardwareDst
		}
		// These callbacks can take a reader before the first payload arrives.
		if !p.options.Stream && (p.hooks.OnFlowCreated != nil || p.hooks.OnFlowPacket != nil) {
			flow.openStreams()
		}
		flow.init(p.hooks.OnFlowCreated, p.hooks.OnFrameReassembled, p.hooks.OnFrameArrived, p.hooks.OnFlowClosed)
		if opening != nil {
			initial := flow.ClientConn
			for _, observation := range opening.observations {
				p.observeFlowPacket(flow, initial, CaptureEvidence{Ref: observation.ref}, observation.captured, int(observation.size), tcpSYNFlag)
			}
			first := opening.observations[0]
			p.evidence = CaptureEvidence{Ref: first.ref}
			initial.FeedClient(&layers.TCP{SrcPort: layers.TCPPort(src.Port), DstPort: layers.TCPPort(dst.Port), Seq: opening.sequence, SYN: true, Window: opening.window}, first.captured)
		}
	}
	// Port alone cannot identify direction when endpoints use the same port.
	conn := flow.ServerConn
	if flow.ClientConn.sentBy(srcIP, uint16(tcp.SrcPort)) {
		conn = flow.ClientConn
	}
	p.evidence = evidence
	p.observeFlowPacket(flow, conn, evidence, ts, size, flags)
	conn.FeedClient(tcp, ts)
	if flow.ClientConn.IsClosed() {
		flow.ClientConn.discardPending()
	}
	if flow.ServerConn.IsClosed() {
		flow.ServerConn.discardPending()
	}
}

// observeFlowPacket counts a packet toward its flow record, then runs packet
// callbacks. size is the declared IP length.
func (p *TrafficPool) observeFlowPacket(flow *TrafficFlow, conn *TrafficConnection, evidence CaptureEvidence, ts time.Time, size int, flags uint8) {
	flow.observeTCP(conn, ts, size, flags)
	if h := p.hooks.OnFlowPacket; h != nil {
		refs := append([]PacketReference(nil), evidence.Refs...)
		if len(refs) == 0 {
			refs = []PacketReference{evidence.Ref}
		}
		h(flow, conn, refs, ts)
	}
}

func (p *TrafficPool) flowhash(netType, srcAddr, dstAddr string) string {
	hashMaterial := []string{netType, srcAddr, dstAddr}
	sort.Strings(hashMaterial)
	return sha256Hex(strings.Join(hashMaterial, "-"))
}

// addrHash equals flowhash(netType, src.String(), dst.String()) without
// building intermediate strings.
func (p *TrafficPool) addrHash(netType string, src, dst *net.TCPAddr) string {
	var a, b [64]byte
	var buf [160]byte
	parts := [3][]byte{[]byte(netType), nil, nil}
	for i, addr := range [2]*net.TCPAddr{src, dst} {
		ip, ok := netip.AddrFromSlice(addr.IP)
		if !ok || addr.Zone != "" {
			return p.flowhash(netType, src.String(), dst.String())
		}
		parts[i+1] = netip.AddrPortFrom(ip.Unmap(), uint16(addr.Port)).AppendTo([][]byte{a[:0], b[:0]}[i])
	}
	for i := 1; i < len(parts); i++ {
		for j := i; j > 0 && bytes.Compare(parts[j-1], parts[j]) > 0; j-- {
			parts[j-1], parts[j] = parts[j], parts[j-1]
		}
	}
	material := append(append(append(append(append(buf[:0], parts[0]...), '-'), parts[1]...), '-'), parts[2]...)
	sum := sha256.Sum256(material)
	return hex.EncodeToString(sum[:])
}

// macName shares the string form of each recently seen MAC across flows.
func (p *TrafficPool) macName(mac net.HardwareAddr) string {
	if len(mac) != 6 {
		return mac.String()
	}
	if name, ok := p.macNames[[6]byte(mac)]; ok {
		return name
	}
	if len(p.macNames) >= 4096 || p.macNames == nil {
		p.macNames = make(map[[6]byte]string)
	}
	name := mac.String()
	p.macNames[[6]byte(mac)] = name
	return name
}

// sha256Hex equals codec.Sha256 without formatting through fmt.
func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (p *TrafficPool) retireFlows() {
	for _, retired := range p.flowCache.takeRetired() {
		retired.flow.finishRecord()
		p.finishFlow(retired.flow, retired.reason)
	}
}

func (p *TrafficPool) finishFlow(f *TrafficFlow, reason TrafficFlowCloseReason) {
	defer f.discardOpening()
	if p.owner != nil {
		defer func() {
			if err := recover(); err != nil {
				p.notePanic(err)
			}
		}()
		defer p.drainHTTP(f)
		f.closeWithReason(reason)
		return
	}
	f.closeWithReason(reason)
	p.drainHTTP(f)
}
