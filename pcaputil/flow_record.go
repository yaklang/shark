package pcaputil

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// FlowRecord summarizes one connection when it closes. The client is the
// sender of the first observed packet, or of the SYN when the TCP opening
// was captured. Field names, types and order match Omniel's
// pipeline.FlowRecord, so a struct conversion copies it.
//
// A TCP flow closed by FIN in both directions is delivered when the ACK of
// the last FIN arrives, so that ACK is counted, or once the capture clock
// passes its last packet by tcpFinalACKGrace (one second), whichever comes
// first. Packets of the closed connection after that are not counted.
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
	// packets. Zero selects one minute. Replay measures it in capture time.
	// Live capture measures it on the monotonic clock from when each packet
	// was processed, so a quiet flow closes without further traffic, within
	// a tick of the TCP expiry ticker (at most one second), and wall-clock
	// steps neither close nor hold flows.
	IdleTimeout time.Duration
}

// WithOnFlowRecord delivers a FlowRecord for every TCP, UDP, ICMP and other
// IP flow when it closes, and for the remaining flows when capture ends.
// Calls are serialized; h owns the record. h must not call back into the
// capture. Non-first IP fragments are not counted.
//
// h runs on the goroutine that closes the flow: one feeding packets, a TCP
// reassembly worker or, on live capture, a background expiry goroutine that
// closes idle flows without further packets. No record is delivered after
// the capture's Close returns.
func WithOnFlowRecord(h func(*FlowRecord)) CaptureOption {
	return func(c *CaptureConfig) error {
		if h == nil {
			return fmt.Errorf("flow record callback is nil")
		}
		c.records().handlers = append(c.records().handlers, h)
		return nil
	}
}

// WithFlowRecordLimits configures the non-TCP flow table.
func WithFlowRecordLimits(limits FlowRecordLimits) CaptureOption {
	return func(c *CaptureConfig) error {
		if limits.MaxFlows < 0 || limits.IdleTimeout < 0 {
			return fmt.Errorf("flow record limits must not be negative")
		}
		c.records().limits = limits
		return nil
	}
}

func (c *CaptureConfig) records() *flowRecorder {
	if c.flowRecords == nil {
		c.flowRecords = &flowRecorder{}
	}
	return c.flowRecords
}

// bindCapture links a capture's configuration and its TCP pool. On live
// capture the pool's expiry ticker also ages the non-TCP flow table. Call it
// before the first packet.
func (p *TrafficPool) bindCapture(c *CaptureConfig) {
	c.trafficPool, p.captureConf = p, c
	if r := c.flowRecords; r != nil && !p.options.captureReplay {
		r.liveSince = time.Now()
		p.records.Store(r)
	}
}

// flowRecorder is shared by the capture goroutine, TCP workers and, on live
// capture, the expiry ticker.
type flowRecorder struct {
	active         atomic.Int64 // len(flows), readable without mu
	mu             sync.Mutex
	handlers       []func(*FlowRecord)
	limits         FlowRecordLimits
	flows          map[datagramKey]*datagramFlow
	oldest, newest *datagramFlow // least to most recently seen
	// liveSince starts the monotonic idle clock of a live capture; zero on
	// replay, where the idle clock is the packet timestamp.
	liveSince time.Time
}

func (r *flowRecorder) emit(rec *FlowRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deliver(rec)
}

func (r *flowRecorder) deliver(rec *FlowRecord) {
	for _, h := range r.handlers {
		h(rec)
	}
}

type datagramKey struct {
	domain       CaptureDomain
	a, b         [16]byte // ordered endpoints; IPv4 in IPv4-mapped form
	aPort, bPort uint16
	proto        uint8
	ipv6         bool
}

type datagramFlow struct {
	key        datagramKey
	prev, next *datagramFlow
	first      int64
	last       int64
	seen       int64 // idle clock of the latest packet; see idleClock
	packets    [2]uint64
	bytes      [2]uint64
	clientIsA  bool
	vlan       uint16
	app        string
}

// observeDatagram counts one non-TCP IP packet, identified by its outermost
// IP header, toward its flow record. For ICMP and ICMPv6 sport and dport are
// the message type and code. ipBytes is the length declared by the IP header.
func (c *CaptureConfig) observeDatagram(domain CaptureDomain, vlan uint16, proto layers.IPProtocol, src, dst net.IP, sport, dport uint16, ipBytes int, ts time.Time) {
	r := c.flowRecords
	if r == nil || proto == layers.IPProtocolTCP {
		return
	}
	s, ok1 := netip.AddrFromSlice(src)
	d, ok2 := netip.AddrFromSlice(dst)
	if !ok1 || !ok2 {
		return
	}
	sport, dport, _ = portEquivalents(proto, sport, dport)
	k := datagramKey{domain: domain, a: s.As16(), b: d.As16(), aPort: sport, bPort: dport, proto: uint8(proto), ipv6: !s.Unmap().Is4()}
	senderIsA := true
	if c := bytes.Compare(k.a[:], k.b[:]); c > 0 || c == 0 && k.aPort > k.bPort {
		k.a, k.b, k.aPort, k.bPort = k.b, k.a, k.bPort, k.aPort
		senderIsA = false
	}
	now := ts.UnixNano()
	r.mu.Lock()
	defer r.mu.Unlock()
	clock := r.idleClock(now)
	r.expire(clock)
	f := r.flows[k]
	if f == nil {
		f = r.open(k, now, senderIsA, vlan)
		f.seen = clock
	}
	dir := 0
	if senderIsA != f.clientIsA {
		dir = 1
	}
	f.packets[dir]++
	f.bytes[dir] += uint64(ipBytes)
	if now > f.last {
		f.last = now
	}
	if clock > f.seen {
		f.seen = clock
	}
	r.touch(f)
}

// idleClock is the clock datagram flows age on, in nanoseconds: the packet
// timestamp ts on replay; on live capture, monotonic time since the capture
// started, which the ticker reads without a packet and which system clock
// steps (WSL2 resyncs by seconds) do not move. As for live TCP, processing
// stalled longer than the idle timeout can split a flow.
func (r *flowRecorder) idleClock(ts int64) int64 {
	if r.liveSince.IsZero() {
		return ts
	}
	return int64(time.Since(r.liveSince))
}

// tick closes the live datagram flows idle by now. The TCP expiry ticker
// calls it, so quiet flows close without further packets.
func (r *flowRecorder) tick() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expire(r.idleClock(0))
}

// noteDatagramProtocol records the application protocol of a datagram event.
func (r *flowRecorder) noteDatagramProtocol(e *ProtocolEvent) {
	if r == nil || e.Transport != "udp" || e.Protocol == "" || e.Status != "decoded" && e.Status != "deferred" {
		return
	}
	s, err1 := netip.ParseAddrPort(e.Source)
	d, err2 := netip.ParseAddrPort(e.Destination)
	if err1 != nil || err2 != nil {
		return
	}
	k := datagramKey{domain: e.Domain, a: s.Addr().As16(), b: d.Addr().As16(), aPort: s.Port(), bPort: d.Port(), proto: uint8(layers.IPProtocolUDP), ipv6: !s.Addr().Unmap().Is4()}
	if c := bytes.Compare(k.a[:], k.b[:]); c > 0 || c == 0 && k.aPort > k.bPort {
		k.a, k.b, k.aPort, k.bPort = k.b, k.a, k.bPort, k.aPort
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if f := r.flows[k]; f != nil && f.app == "" {
		f.app = e.Protocol
	}
}

func (r *flowRecorder) open(k datagramKey, now int64, clientIsA bool, vlan uint16) *datagramFlow {
	if r.flows == nil {
		r.flows = make(map[datagramKey]*datagramFlow)
	}
	limit := r.limits.MaxFlows
	if limit == 0 {
		limit = 65536
	}
	for len(r.flows) >= limit {
		r.retire(r.oldest, TrafficFlowCloseReason_RESOURCE_LIMIT)
	}
	f := &datagramFlow{key: k, first: now, last: now, clientIsA: clientIsA, vlan: vlan}
	r.flows[k] = f
	r.active.Add(1)
	return f
}

func (r *flowRecorder) touch(f *datagramFlow) {
	if r.newest == f {
		return
	}
	if f.prev != nil || f.next != nil || r.oldest == f {
		r.unlink(f)
	}
	f.prev = r.newest
	if r.newest != nil {
		r.newest.next = f
	} else {
		r.oldest = f
	}
	r.newest = f
}

func (r *flowRecorder) unlink(f *datagramFlow) {
	if f.prev != nil {
		f.prev.next = f.next
	} else {
		r.oldest = f.next
	}
	if f.next != nil {
		f.next.prev = f.prev
	} else {
		r.newest = f.prev
	}
	f.prev, f.next = nil, nil
}

func (r *flowRecorder) expire(now int64) {
	idle := r.limits.IdleTimeout
	if idle == 0 {
		idle = time.Minute
	}
	for r.oldest != nil && now-r.oldest.seen >= int64(idle) {
		r.retire(r.oldest, TrafficFlowCloseReason_INACTIVE)
	}
}

func (r *flowRecorder) retire(f *datagramFlow, reason TrafficFlowCloseReason) {
	r.unlink(f)
	delete(r.flows, f.key)
	r.active.Add(-1)
	r.deliver(f.record(reason))
}

// close delivers the remaining datagram flows, least recently seen first.
func (r *flowRecorder) close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.oldest != nil {
		r.retire(r.oldest, TrafficFlowCloseReason_CTX_CANCEL)
	}
}

func (f *datagramFlow) record(reason TrafficFlowCloseReason) *FlowRecord {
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
		CloseReason:         string(reason),
		ApplicationProtocol: f.app,
	}
}

// tcpRecord summarizes a TCP flow from its reassembly state.
func (t *TrafficFlow) tcpRecord(reason TrafficFlowCloseReason) *FlowRecord {
	c, s := t.ClientConn, t.ServerConn
	src, _ := netip.AddrFromSlice(c.local.IP)
	dst, _ := netip.AddrFromSlice(s.local.IP)
	src, dst = src.Unmap(), dst.Unmap()
	rec := &FlowRecord{
		CommunityID: CommunityID(layers.IPProtocolTCP, src, dst, uint16(c.local.Port), uint16(s.local.Port)),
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
	if t.binState != nil {
		rec.ApplicationProtocol = t.binState.protocol
	}
	return rec
}

// tcpFinalACKGrace bounds how long a FIN-closed flow's record waits for the
// ACK of the last FIN.
const tcpFinalACKGrace = time.Second

// closeRecord delivers the record of a closing flow. A FIN close lingers for
// the final ACK; see FlowRecord.
func (t *TrafficFlow) closeRecord(r *flowRecorder, reason TrafficFlowCloseReason) {
	p := t.pool
	if reason != TrafficFlowCloseReason_FIN || p.closed || t.lastSeen == 0 {
		r.emit(t.tcpRecord(reason))
		return
	}
	t.recordPending = true
	p.lingering = append(p.lingering, lingeringRecord{t, t.lastSeen + int64(tcpFinalACKGrace)})
}

// lingeringRecord is a FIN-closed flow whose record is due at capture time
// due, Unix nanoseconds.
type lingeringRecord struct {
	flow *TrafficFlow
	due  int64
}

// finishRecord delivers a lingering FIN record, once.
func (t *TrafficFlow) finishRecord() {
	if !t.recordPending {
		return
	}
	t.recordPending = false
	t.pool.captureConf.flowRecords.emit(t.tcpRecord(TrafficFlowCloseReason_FIN))
}

// flushRecords delivers the lingering FIN records due by now, capture time in
// Unix nanoseconds. Called with p.mu held.
func (p *TrafficPool) flushRecords(now int64) {
	for len(p.lingering) > 0 && p.lingering[0].due <= now {
		f := p.lingering[0].flow
		p.lingering[0], p.lingering = lingeringRecord{}, p.lingering[1:]
		f.finishRecord()
	}
	if len(p.lingering) == 0 {
		p.lingering = nil
	}
}

// liveFlows counts TCP flows admitted to the reassembly table that have not
// closed. Worker pools share their coordinator's counter.
func (p *TrafficPool) liveFlows() *atomic.Int64 {
	if p.owner != nil {
		return &p.owner.openFlows
	}
	return &p.openFlows
}

// observeTCP counts one packet sent on conn.
func (t *TrafficFlow) observeTCP(conn *TrafficConnection, ts time.Time, ipBytes int, flags uint8) {
	conn.packets++
	conn.bytes += uint64(ipBytes)
	conn.tcpFlags |= flags
	if ts.IsZero() {
		return
	}
	now := ts.UnixNano()
	if t.firstSeen == 0 || now < t.firstSeen {
		t.firstSeen = now
	}
	if now > t.lastSeen {
		t.lastSeen = now
	}
}

const (
	tcpSYNFlag = 2
	tcpACKFlag = 16
)

func tcpFlagByte(tcp *layers.TCP) uint8 {
	var f uint8
	for i, set := range [8]bool{tcp.FIN, tcp.SYN, tcp.RST, tcp.PSH, tcp.ACK, tcp.URG, tcp.ECE, tcp.CWR} {
		if set {
			f |= 1 << i
		}
	}
	return f
}

// ipLength is the packet length declared by its IP header. Synthetic layers
// without a length use the header size plus the payload size.
func ipLength(network gopacket.SerializableLayer, payload int) int {
	switch ip := network.(type) {
	case *layers.IPv4:
		if ip.Length != 0 {
			return int(ip.Length)
		}
		return max(int(ip.IHL)*4, 20) + payload
	case *layers.IPv6:
		if ip.Length != 0 {
			return 40 + int(ip.Length)
		}
		return 40 + payload
	}
	return 0
}

// observePacketDatagram feeds observeDatagram from a decoded packet's
// outermost IP header. TCP is counted by the reassembly table.
func (c *CaptureConfig) observePacketDatagram(packet gopacket.Packet) {
	if c.flowRecords == nil {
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
			src, dst, proto, size = l.SrcIP, l.DstIP, l.Protocol, ipLength(l, len(l.Payload))
		case *layers.IPv6:
			src, dst, proto, size = l.SrcIP, l.DstIP, l.NextHeader, ipLength(l, len(l.Payload))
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
	c.observeDatagram(packetEvidence(packet).Ref.Domain, vlan, proto, src, dst, sport, dport, size, packet.Metadata().Timestamp)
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

// ipEndpoints returns the addresses and declared length of an IP layer.
func ipEndpoints(network gopacket.SerializableLayer, payload int) (src, dst net.IP, size int) {
	switch ip := network.(type) {
	case *layers.IPv4:
		src, dst = ip.SrcIP, ip.DstIP
	case *layers.IPv6:
		src, dst = ip.SrcIP, ip.DstIP
	}
	return src, dst, ipLength(network, payload)
}

func transportName(proto layers.IPProtocol) string {
	switch proto {
	case layers.IPProtocolTCP:
		return "tcp"
	case layers.IPProtocolUDP:
		return "udp"
	case layers.IPProtocolICMPv4:
		return "icmp"
	case layers.IPProtocolICMPv6:
		return "icmp6"
	case layers.IPProtocolSCTP:
		return "sctp"
	}
	name := proto.String()
	if strings.HasPrefix(name, "Unknown") {
		return strconv.Itoa(int(proto))
	}
	return strings.ToLower(name)
}

var icmpCounterparts = map[layers.IPProtocol]map[uint16]uint16{
	layers.IPProtocolICMPv4: {8: 0, 0: 8, 13: 14, 14: 13, 15: 16, 16: 15, 10: 9, 9: 10, 17: 18, 18: 17},
	layers.IPProtocolICMPv6: {128: 129, 129: 128, 130: 131, 131: 130, 133: 134, 134: 133, 135: 136, 136: 135, 139: 140, 140: 139, 144: 145, 145: 144},
}

// portEquivalents maps ICMP type and code to Community ID ports. One-way
// messages keep their sender order.
func portEquivalents(proto layers.IPProtocol, sport, dport uint16) (uint16, uint16, bool) {
	if proto != layers.IPProtocolICMPv4 && proto != layers.IPProtocolICMPv6 {
		return sport, dport, false
	}
	table := icmpCounterparts[proto]
	if peer, ok := table[sport]; ok {
		return sport, peer, false
	}
	return sport, dport, true
}

// CommunityID returns the Community ID v1 hash (seed 0) of a flow. Direction
// does not matter. For ICMP and ICMPv6 pass the type as sport and the code as
// dport.
func CommunityID(proto layers.IPProtocol, src, dst netip.Addr, sport, dport uint16) string {
	sum := CommunityIDHash(proto, src, dst, sport, dport)
	return "1:" + base64.StdEncoding.EncodeToString(sum[:])
}

// CommunityIDHash returns the raw SHA-1 digest behind CommunityID, for callers
// that index flows without the base64 text form.
func CommunityIDHash(proto layers.IPProtocol, src, dst netip.Addr, sport, dport uint16) [sha1.Size]byte {
	sport, dport, oneWay := portEquivalents(proto, sport, dport)
	if !oneWay {
		if c := src.Compare(dst); c > 0 || c == 0 && sport > dport {
			src, dst, sport, dport = dst, src, dport, sport
		}
	}
	var buf [40]byte
	b := append(buf[:0], 0, 0)
	b = appendAddr(b, src)
	b = appendAddr(b, dst)
	b = append(b, uint8(proto), 0)
	switch proto {
	case layers.IPProtocolTCP, layers.IPProtocolUDP, layers.IPProtocolSCTP, layers.IPProtocolICMPv4, layers.IPProtocolICMPv6:
		b = binary.BigEndian.AppendUint16(b, sport)
		b = binary.BigEndian.AppendUint16(b, dport)
	}
	return sha1.Sum(b)
}

func appendAddr(b []byte, a netip.Addr) []byte {
	if a.Is4() {
		v := a.As4()
		return append(b, v[:]...)
	}
	v := a.As16()
	return append(b, v[:]...)
}
