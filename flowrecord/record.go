package flowrecord

import (
	"bytes"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark/bounded"
	"github.com/yaklang/shark/pcapio"
)

// FlowRecord summarizes one connection when it closes. The client is the
// sender of the first observed packet, or of the SYN when the TCP opening
// was captured. Field names, types and order match Omniel's
// pipeline.FlowRecord, so a struct conversion copies it.
//
// A TCP flow closed by FIN in both directions is delivered when the ACK of
// the last FIN arrives, the grace period expires, or the flow leaves the
// table. The grace period is one second of elapsed time on live capture or
// of packet time in the same capture domain on replay. Later packets are ignored.
type FlowRecord struct {
	// CommunityID is the Community ID v1 (seed 0) of the client->server tuple.
	CommunityID string
	// Transport is "tcp", "udp", "icmp", "icmp6", "sctp" or the lowercase
	// IP protocol name (its number when unnamed).
	Transport    string
	SrcIP, DstIP string
	// ICMP flows carry the Community ID port equivalents: the client's type,
	// then the counterpart type of a request/reply pair or the code.
	SrcPort, DstPort uint16
	// VLAN is the outermost 802.1Q ID of the first packet.
	VLAN        uint16
	FirstSeenNs int64 // capture time, Unix nanoseconds UTC
	LastSeenNs  int64
	Packets     [2]uint64 // index 0: client->server, 1: server->client
	// Bytes counts IP bytes, header included, as declared by the IP header,
	// also for truncated captures.
	Bytes [2]uint64
	// TCPFlags is the union of TCP flags sent in each direction.
	TCPFlags [2]uint8
	// CloseReason is "fin", "rst", "inactive", "resource-limit",
	// "ctx-canceled" (pool closed, including EOF) or a TCP reuse reason.
	CloseReason string
	// ApplicationProtocol is the protocol identified by the protocol
	// parser, empty when none was identified or protocol parsing is off.
	ApplicationProtocol string
}

// FlowRecordLimits bound the table of non-TCP flows (UDP, ICMP, other IP
// protocols). TCP flows live in the reassembly table and use its limits.
type FlowRecordLimits struct {
	// MaxFlows closes the least recently seen flow with "resource-limit"
	// when exceeded. Zero selects 65536.
	MaxFlows int
	// IdleTimeout closes a flow with "inactive" after this long without
	// packets. Replay uses packet timestamps. Live capture uses elapsed
	// time and checks idle flows at least once a second. Zero selects one minute.
	IdleTimeout time.Duration
}

// RecorderOptions configures a non-TCP datagram flow recorder.
type RecorderOptions struct {
	Limits   FlowRecordLimits
	Handlers []func(*FlowRecord)
	// Replay selects capture-timestamp monotonic replay time. Live mode uses
	// elapsed monotonic wall time.
	Replay  bool
	OnPanic func(any)
}

type datagramKey struct {
	domain       pcapio.CaptureDomain
	a, b         [16]byte // ordered endpoints; IPv4 in IPv4-mapped form
	aPort, bPort uint16
	proto        uint8
	ipv6         bool
}

type datagramFlow struct {
	key       datagramKey
	first     int64
	last      int64
	packets   [2]uint64
	bytes     [2]uint64
	clientIsA bool
	vlan      uint16
	app       string
}

// Recorder is a serialized non-TCP datagram flow table. It uses bounded clocks
// and a bounded LRU map with capacity and idle expiry.
type Recorder struct {
	active   atomic.Int64 // len(flows), readable without mu
	mu       sync.Mutex
	handlers []func(*FlowRecord)
	limits   FlowRecordLimits
	onPanic  func(any)
	replay   bool
	clock    bounded.Clock
	flows    *bounded.LRUMap[datagramKey, *datagramFlow]
}

// NewRecorder creates a datagram flow recorder.
func NewRecorder(opts RecorderOptions) *Recorder {
	r := &Recorder{
		handlers: append([]func(*FlowRecord){}, opts.Handlers...),
		limits:   opts.Limits,
		onPanic:  opts.OnPanic,
		replay:   opts.Replay,
	}
	if opts.Replay {
		r.clock = bounded.NewReplayClock()
	} else {
		r.clock = bounded.NewLiveClock()
	}
	r.flows = r.newMap()
	return r
}

// SetReplay switches between live monotonic elapsed time and capture timestamp
// replay time. It is intended to be called before observations begin.
func (r *Recorder) SetReplay(replay bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.replay == replay {
		return
	}
	r.replay = replay
	if replay {
		r.clock = bounded.NewReplayClock()
	} else {
		r.clock = bounded.NewLiveClock()
	}
}

// HasHandlers reports whether any callback is registered.
func (r *Recorder) HasHandlers() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.handlers) > 0
}

func (r *Recorder) normalizedLimits() (capacity int, ttl time.Duration) {
	capacity = r.limits.MaxFlows
	if capacity <= 0 {
		capacity = 65536
	}
	ttl = r.limits.IdleTimeout
	if ttl <= 0 {
		ttl = time.Minute
	}
	return capacity, ttl
}

func (r *Recorder) newMap() *bounded.LRUMap[datagramKey, *datagramFlow] {
	capacity, ttl := r.normalizedLimits()
	m := bounded.NewLRUMapWithTTL[datagramKey, *datagramFlow](capacity, ttl, func(ev bounded.Eviction[datagramKey, *datagramFlow]) {
		reason := "inactive"
		switch ev.Reason {
		case bounded.EvictCapacity:
			reason = "resource-limit"
		case bounded.EvictRemoved:
			reason = "ctx-canceled"
		}
		if r.flows != nil {
			r.active.Store(int64(r.flows.Len()))
		}
		r.deliverLocked(ev.Value.record(reason))
	})
	return m
}

// AddHandler appends a flow callback.
func (r *Recorder) AddHandler(h func(*FlowRecord)) {
	if r == nil || h == nil {
		return
	}
	r.mu.Lock()
	r.handlers = append(r.handlers, h)
	r.mu.Unlock()
}

// SetOnPanic installs a callback panic observer.
func (r *Recorder) SetOnPanic(onPanic func(any)) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.onPanic = onPanic
	r.mu.Unlock()
}

// SetLimits updates capacity and idle timeout. Existing active flows are kept.
func (r *Recorder) SetLimits(limits FlowRecordLimits) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.limits = limits
	if r.flows != nil {
		capacity, ttl := r.normalizedLimits()
		r.flows.UpdateLimits(capacity, ttl)
	}
}

// Limits returns current recorder limits.
func (r *Recorder) Limits() FlowRecordLimits {
	if r == nil {
		return FlowRecordLimits{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.limits
}

// Len returns the number of resident flows.
func (r *Recorder) Len() int {
	if r == nil || r.flows == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.flows.Len()
}

// Active returns the number of resident non-TCP flows without blocking.
func (r *Recorder) Active() int64 {
	if r == nil {
		return 0
	}
	return r.active.Load()
}

// Emit delivers one flow record to all handlers.
func (r *Recorder) Emit(rec *FlowRecord) {
	if r == nil || rec == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deliverLocked(rec)
}

func (r *Recorder) deliverLocked(rec *FlowRecord) {
	for i, h := range r.handlers {
		if i == len(r.handlers)-1 {
			r.callLocked(h, rec)
		} else {
			owned := *rec
			r.callLocked(h, &owned)
		}
	}
}

func (r *Recorder) callLocked(h func(*FlowRecord), rec *FlowRecord) {
	defer func() {
		if v := recover(); v != nil {
			if r.onPanic == nil {
				panic(v)
			}
			r.onPanic(v)
		}
	}()
	h(rec)
}

// Tick performs live idle expiry based on monotonic clock time.
func (r *Recorder) Tick() {
	if r == nil || r.replay {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.flows != nil {
		r.flows.Cleanup(r.clock.Now())
	}
}

// ObserveDatagram counts one non-TCP IP packet, identified by its outermost
// IP header, toward its flow record. For ICMP and ICMPv6 sport and dport are
// the message type and code. ipBytes is the length declared by the IP header.
func (r *Recorder) ObserveDatagram(domain pcapio.CaptureDomain, vlan uint16, proto layers.IPProtocol, src, dst net.IP, sport, dport uint16, ipBytes int, ts time.Time) {
	if r == nil || proto == layers.IPProtocolTCP {
		return
	}
	s, ok1 := netip.AddrFromSlice(src)
	d, ok2 := netip.AddrFromSlice(dst)
	if !ok1 || !ok2 {
		return
	}
	sport, dport, oneWay := portEquivalents(proto, sport, dport)
	k := datagramKey{domain: domain, a: s.As16(), b: d.As16(), aPort: sport, bPort: dport, proto: uint8(proto), ipv6: !s.Unmap().Is4()}
	senderIsA := true
	if c := bytes.Compare(k.a[:], k.b[:]); !oneWay && (c > 0 || c == 0 && k.aPort > k.bPort) {
		k.a, k.b, k.aPort, k.bPort = k.b, k.a, k.bPort, k.aPort
		senderIsA = false
	}
	now := ts.UnixNano()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.flows == nil {
		r.flows = r.newMap()
	}
	var idle time.Time
	if r.replay {
		idle = r.clock.(*bounded.ReplayClock).Observe(ts)
	} else {
		// Live idle timing is checked with the monotonic elapsed clock.
		idle = r.clock.Now()
	}
	f, ok := r.flows.GetAt(k, idle)
	if !ok || f == nil {
		f = &datagramFlow{key: k, first: now, last: now, clientIsA: senderIsA, vlan: vlan}
		r.flows.SetAt(k, f, idle)
		r.active.Store(int64(r.flows.Len()))
	}
	dir := 0
	if senderIsA != f.clientIsA {
		dir = 1
	}
	f.packets[dir]++
	f.bytes[dir] += uint64(ipBytes)
	f.first = min(f.first, now)
	f.last = max(f.last, now)
}

// NoteDatagramProtocol records the application protocol of a decoded UDP
// event for the matching flow.
func (r *Recorder) NoteDatagramProtocol(domain pcapio.CaptureDomain, source, destination, transport, protocol, status string) {
	if r == nil || transport != "udp" || protocol == "" || status != "decoded" && status != "deferred" {
		return
	}
	s, err1 := netip.ParseAddrPort(source)
	d, err2 := netip.ParseAddrPort(destination)
	if err1 != nil || err2 != nil {
		return
	}
	k := datagramKey{domain: domain, a: s.Addr().As16(), b: d.Addr().As16(), aPort: s.Port(), bPort: d.Port(), proto: uint8(layers.IPProtocolUDP), ipv6: !s.Addr().Unmap().Is4()}
	if c := bytes.Compare(k.a[:], k.b[:]); c > 0 || c == 0 && k.aPort > k.bPort {
		k.a, k.b, k.aPort, k.bPort = k.b, k.a, k.bPort, k.aPort
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.flows == nil {
		return
	}
	if f, ok := r.flows.Peek(k); ok && f != nil && f.app == "" {
		f.app = protocol
	}
}

// ObservePacketDatagram feeds a decoded packet's outermost IP header. TCP is
// counted by the reassembly table.
func (r *Recorder) ObservePacketDatagram(packet gopacket.Packet) {
	if r == nil || packet == nil {
		return
	}
	var vlan uint16
	var src, dst net.IP
	var proto layers.IPProtocol
	var size int
	all := packet.Layers()
	i := 0
	for ; i < len(all) && src == nil; i++ {
		switch l := all[i].(type) {
		case *layers.Dot1Q:
			if vlan == 0 {
				vlan = l.VLANIdentifier
			}
		case *layers.IPv4:
			if l.FragOffset != 0 {
				return
			}
			src, dst, proto, size = l.SrcIP, l.DstIP, l.Protocol, IPLength(l, len(l.Payload))
		case *layers.IPv6:
			src, dst, proto, size = l.SrcIP, l.DstIP, l.NextHeader, IPLength(l, len(l.Payload))
			if l.HopByHop != nil {
				proto = l.HopByHop.NextHeader
			}
		}
	}
	if src == nil {
		return
	}
	sport, dport, ok := transportPorts(all[i:], &proto)
	if !ok {
		return
	}
	domain := pcapio.EvidenceFrom(packet.Metadata().CaptureInfo).Ref.Domain
	r.ObserveDatagram(domain, vlan, proto, src, dst, sport, dport, size, packet.Metadata().Timestamp)
}

// transportPorts reads the ports (ICMP type and code) of the layer directly
// above an IP header, following IPv6 extension headers into proto. A
// non-first IPv6 fragment is not counted.
func transportPorts(above []gopacket.Layer, proto *layers.IPProtocol) (uint16, uint16, bool) {
	for _, layer := range above {
		switch l := layer.(type) {
		case *layers.IPv6HopByHop:
			*proto = l.NextHeader
		case *layers.IPv6Destination:
			*proto = l.NextHeader
		case *layers.IPv6Routing:
			*proto = l.NextHeader
		case *layers.IPv6Fragment:
			if l.FragmentOffset != 0 {
				return 0, 0, false
			}
			*proto = l.NextHeader
		case *layers.UDP:
			return uint16(l.SrcPort), uint16(l.DstPort), true
		case *layers.SCTP:
			return uint16(l.SrcPort), uint16(l.DstPort), true
		case *layers.ICMPv4:
			return uint16(l.TypeCode.Type()), uint16(l.TypeCode.Code()), true
		case *layers.ICMPv6:
			return uint16(l.TypeCode.Type()), uint16(l.TypeCode.Code()), true
		default:
			return 0, 0, true
		}
	}
	return 0, 0, true
}

// Close delivers remaining flows least-recently-seen first.
func (r *Recorder) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.flows != nil {
		r.flows.Clear()
	}
	r.active.Store(0)
}

func (f *datagramFlow) record(reason string) *FlowRecord {
	k := f.key
	client, server, cport, sport := k.a, k.b, k.aPort, k.bPort
	if !f.clientIsA {
		client, server, cport, sport = k.b, k.a, k.bPort, k.aPort
	}
	src, dst := netip.AddrFrom16(client).Unmap(), netip.AddrFrom16(server).Unmap()
	proto := layers.IPProtocol(k.proto)
	return &FlowRecord{
		CommunityID:         CommunityID(proto, src, dst, cport, sport),
		Transport:           transportName(proto),
		SrcIP:               src.String(),
		DstIP:               dst.String(),
		SrcPort:             cport,
		DstPort:             sport,
		VLAN:                f.vlan,
		FirstSeenNs:         f.first,
		LastSeenNs:          f.last,
		Packets:             f.packets,
		Bytes:               f.bytes,
		CloseReason:         reason,
		ApplicationProtocol: f.app,
	}
}
