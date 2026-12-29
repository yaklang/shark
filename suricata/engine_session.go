package suricata

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark/pcaputil"
)

func sessionPacket(transport string, firstPort, secondPort uint16, direction int, ts time.Time) gopacket.Packet {
	src := net.IPv4(192, 0, 2, 1).To4()
	dst := net.IPv4(192, 0, 2, 2).To4()
	sp, dp := firstPort, secondPort
	if direction == 1 {
		src, dst = dst, src
		sp, dp = dp, sp
	}
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 1, 2, 3, 4, 5},
		DstMAC:       net.HardwareAddr{6, 7, 8, 9, 10, 11},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: src, DstIP: dst}
	if transport == "udp" {
		ip.Protocol = layers.IPProtocolUDP
	}
	var l4 gopacket.SerializableLayer
	if transport == "udp" {
		l4 = &layers.UDP{SrcPort: layers.UDPPort(sp), DstPort: layers.UDPPort(dp)}
	} else {
		tcp := &layers.TCP{SrcPort: layers.TCPPort(sp), DstPort: layers.TCPPort(dp), PSH: true, ACK: true}
		tcp.SetNetworkLayerForChecksum(ip)
		l4 = tcp
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: false}, eth, ip, l4, gopacket.Payload(nil)); err != nil {
		return nil
	}
	raw := append([]byte(nil), buf.Bytes()...)
	pkt := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.DecodeOptions{Lazy: false, NoCopy: true})
	if pkt != nil && pkt.Metadata() != nil {
		pkt.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(raw), Length: len(raw)}
	}
	return pkt
}

var sessionFlowSequence atomic.Uint64

// MatchPacket evaluates stateless packet rules against one packet and returns
// owned alerts. Rules requiring flow state are skipped; use Handle or a capture
// binding for stateful matching.
func (e *Engine) MatchPacket(pkt gopacket.Packet) []*Alert {
	if e == nil || pkt == nil {
		return nil
	}
	e.lifecycleMu.Lock()
	if e.closed {
		e.lifecycleMu.Unlock()
		return nil
	}
	stateful := e.stateful
	e.lifecycleMu.Unlock()
	if stateful == nil || stateful.closed.Load() {
		return nil
	}
	stateful.snapshotMu.RLock()
	defer stateful.snapshotMu.RUnlock()
	snap := stateful.snapshot
	if snap == nil {
		return nil
	}
	now := time.Now()
	if meta := pkt.Metadata(); meta != nil && !meta.Timestamp.IsZero() {
		now = meta.Timestamp
	}
	var alerts []*Alert
	for _, plan := range snap.plans {
		if plan == nil || plan.Rule == nil || !plan.stateless() {
			continue
		}
		matched, err := plan.Matcher.MatchPackageWithError(pkt)
		if err != nil || !matched {
			continue
		}
		alert := toAlert(Alert{
			Timestamp: now,
			Rule:      plan.Rule,
			View:      ViewNormalizedPacket,
			Protocol:  plan.Rule.Protocol,
			Summary:   plan.Rule.Message,
		})
		alerts = append(alerts, alert)
	}
	return alerts
}

// SessionOption returns a pcaputil session option that feeds already-reassembled
// protocol session bytes and decoded L7 messages into this engine. Each
// shark.NewSession(..., eng.SessionOption()) invocation gets an isolated flow
// identity without retaining any package-global engine reference.
func (e *Engine) SessionOption() pcaputil.ProtocolSessionOption {
	return pcaputil.WithSessionObserverFactory(func() pcaputil.ProtocolSessionObserver {
		st := &sessionBindingState{}
		return pcaputil.ProtocolSessionObserver{
			OnEvent: func(transport string, firstPort, secondPort uint16, event *pcaputil.ProtocolEvent) {
				if event == nil {
					return
				}
				stateful, flow, created := e.sessionBindingFor(st, transport, firstPort, secondPort)
				if stateful == nil {
					return
				}
				if created {
					stateful.Handle(InspectionEvent{View: ViewFlowCreated, Flow: flow})
					if f := stateful.flow(flow.Key, true); f != nil {
						f.mu.Lock()
						f.transport = flow.IPProtocol
						f.synSeen, f.synAckSeen, f.established, f.roleConfirmed = true, true, true, true
						f.synDirection, f.clientDirection = 0, 0
						if f.firstSeen.IsZero() {
							f.firstSeen = event.Timestamp
						}
						f.mu.Unlock()
					}
				}
				refs := append([]pcaputil.PacketReference(nil), event.SourceBytes.PacketRefs...)
				ts := event.Timestamp
				if ts.IsZero() {
					ts = time.Now()
				}
				payload := append([]byte(nil), event.Raw...)
				pkt := sessionPacket(transport, firstPort, secondPort, event.Direction, ts)
				transaction := InspectionEvent{
					View:       ViewTransaction,
					Timestamp:  ts,
					Flow:       flow,
					Direction:  event.Direction,
					Packet:     pkt,
					Payload:    payload,
					References: refs,
					Protocol:   event,
				}
				stateful.Handle(transaction)
				if len(payload) > 0 {
					stateful.Handle(InspectionEvent{
						View:       ViewStream,
						Timestamp:  ts,
						Flow:       flow,
						Direction:  event.Direction,
						Packet:     pkt,
						Payload:    payload,
						References: refs,
						Protocol:   event,
					})
				}
			},
			OnClose: func(transport string, firstPort, secondPort uint16) {
				stateful := e.currentStateful()
				if stateful == nil {
					return
				}
				st.mu.Lock()
				if !st.created {
					st.mu.Unlock()
					return
				}
				key := st.lastKey
				st.created = false
				st.lastKey = FlowKey{}
				st.mu.Unlock()
				proto := uint8(layers.IPProtocolTCP)
				if transport == "udp" {
					proto = uint8(layers.IPProtocolUDP)
				}
				flow := FlowSnapshot{
					Key:        key,
					First:      Endpoint{Address: netip.MustParseAddr("192.0.2.1"), Port: firstPort},
					Second:     Endpoint{Address: netip.MustParseAddr("192.0.2.2"), Port: secondPort},
					IPv4:       true,
					IPProtocol: proto,
				}
				stateful.Handle(InspectionEvent{
					View:        ViewFlowClosed,
					Timestamp:   time.Now(),
					Flow:        flow,
					CloseReason: pcaputil.TrafficFlowCloseReason_FIN,
				})
			},
		}
	})
}

type sessionBindingState struct {
	mu      sync.Mutex
	lastKey FlowKey
	created bool
}

func (e *Engine) currentStateful() *StatefulEngine {
	if e == nil {
		return nil
	}
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()
	if e.closed {
		return nil
	}
	return e.stateful
}

func (e *Engine) sessionBindingFor(st *sessionBindingState, transport string, firstPort, secondPort uint16) (*StatefulEngine, FlowSnapshot, bool) {
	stateful := e.currentStateful()
	if stateful == nil {
		return nil, FlowSnapshot{}, false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	proto := uint8(layers.IPProtocolTCP)
	key := st.lastKey
	if key.Generation == 0 {
		key = FlowKey{Domain: pcaputil.CaptureDomain{}, Generation: (1 << 62) + sessionFlowSequence.Add(1)}
		st.lastKey = key
	}
	if transport == "udp" {
		proto = uint8(layers.IPProtocolUDP)
	}
	flow := FlowSnapshot{
		Key:        key,
		First:      Endpoint{Address: netip.MustParseAddr("192.0.2.1"), Port: firstPort},
		Second:     Endpoint{Address: netip.MustParseAddr("192.0.2.2"), Port: secondPort},
		IPv4:       true,
		IPProtocol: proto,
	}
	created := !st.created
	st.created = true
	return stateful, flow, created
}
