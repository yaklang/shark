package pcaputil

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark/flowrecord"
)

// Public type aliases preserve the historical pcaputil surface.
type (
	FlowRecord       = flowrecord.FlowRecord
	FlowRecordLimits = flowrecord.FlowRecordLimits
	flowRecorder     = flowrecord.Recorder
)

// CommunityID returns the Community ID v1 hash (seed 0) of a flow.
func CommunityID(proto layers.IPProtocol, src, dst netip.Addr, sport, dport uint16) string {
	return flowrecord.CommunityID(proto, src, dst, sport, dport)
}

// CommunityIDHash returns the raw SHA-1 digest behind CommunityID.
func CommunityIDHash(proto layers.IPProtocol, src, dst netip.Addr, sport, dport uint16) [20]byte {
	return flowrecord.CommunityIDHash(proto, src, dst, sport, dport)
}

// WithOnFlowRecord delivers a FlowRecord for every TCP, UDP, ICMP and other
// IP flow when it closes, and for the remaining flows when capture ends.
// Calls are serialized. Each handler owns its record and may be called by
// a worker or the live expiry ticker. It must not call back into the capture.
// Non-first IP fragments are not counted.
func WithOnFlowRecord(h func(*FlowRecord)) CaptureOption {
	return func(c *CaptureConfig) error {
		if h == nil {
			return fmt.Errorf("flow record callback is nil")
		}
		c.records().AddHandler(h)
		return nil
	}
}

// WithFlowRecordLimits configures the non-TCP flow table.
func WithFlowRecordLimits(limits FlowRecordLimits) CaptureOption {
	return func(c *CaptureConfig) error {
		if limits.MaxFlows < 0 || limits.IdleTimeout < 0 {
			return fmt.Errorf("flow record limits must not be negative")
		}
		c.flowRecordLimits = limits
		if c.flowRecords != nil {
			c.flowRecords.SetLimits(limits)
		}
		return nil
	}
}

func (c *CaptureConfig) records() *flowRecorder {
	if c.flowRecords == nil {
		c.flowRecords = flowrecord.NewRecorder(flowrecord.RecorderOptions{
			Limits: c.flowRecordLimits,
			Replay: c.offlineReplayClock || c.Filename != "",
		})
	}
	return c.flowRecords
}

func composeFrameHandlers(handlers []func(*TrafficFlow, *TrafficConnection, *TrafficFrame)) func(*TrafficFlow, *TrafficConnection, *TrafficFrame) {
	if len(handlers) == 0 {
		return nil
	}
	hs := append([]func(*TrafficFlow, *TrafficConnection, *TrafficFrame){}, handlers...)
	return func(flow *TrafficFlow, conn *TrafficConnection, frame *TrafficFrame) {
		for _, h := range hs {
			if h != nil {
				h(flow, conn, frame)
			}
		}
	}
}

func composePacketHandlers(handlers []func(*TrafficFlow, *TrafficConnection, []PacketReference, time.Time)) func(*TrafficFlow, *TrafficConnection, []PacketReference, time.Time) {
	if len(handlers) == 0 {
		return nil
	}
	hs := append([]func(*TrafficFlow, *TrafficConnection, []PacketReference, time.Time){}, handlers...)
	return func(flow *TrafficFlow, conn *TrafficConnection, refs []PacketReference, ts time.Time) {
		for _, h := range hs {
			if h != nil {
				h(flow, conn, refs, ts)
			}
		}
	}
}

func bindCapture(p *TrafficPool, c *CaptureConfig) {
	c.trafficPool = p
	hooks := PoolHooks{
		OnFlowCreated:      c.onFlowCreated,
		OnFlowClosed:       c.onFlowClosed,
		OnFlowPacket:       composePacketHandlers(c.onFlowPacket),
		OnFrameArrived:     composeFrameHandlers(c.onFrameArrived),
		OnFrameReassembled: composeFrameHandlers(c.onFrameReassembled),
		OnHTTPFlow:         c.onHTTPFlow,
		WaitGroup:          c.wg,
	}
	if c.binParser != nil {
		parser := c.binParser
		hooks.NewStreamSession = func(flow *TrafficFlow) StreamSession {
			return parser.newFlow(flow)
		}
	}
	conf := c
	hooks.WorkerPacketHandler = func(ctx context.Context, target *TrafficPool, raw []byte, ci gopacket.CaptureInfo, link layers.LinkType, evidence CaptureEvidence) {
		workerConf := *conf
		workerConf.trafficPool = target
		decoder := offlineDecoder{conf: &workerConf, link: link}
		decoder.feedWithEvidence(ctx, raw, ci, evidence)
	}
	r := c.flowRecords
	if r != nil && r.HasHandlers() {
		r.SetOnPanic(p.NotePanic)
		hooks.FlowRecorder = r
	}
	p.SetHooks(hooks)
}

// observeDatagram counts one non-TCP IP packet toward its flow record.
func (c *CaptureConfig) observeDatagram(domain CaptureDomain, vlan uint16, proto layers.IPProtocol, src, dst net.IP, sport, dport uint16, ipBytes int, ts time.Time) {
	r := c.flowRecords
	if r == nil || !r.HasHandlers() {
		return
	}
	r.ObserveDatagram(domain, vlan, proto, src, dst, sport, dport, ipBytes, ts)
}

// NoteDatagramProtocol records the application protocol of a datagram event.
func NoteDatagramProtocol(r *flowRecorder, e *ProtocolEvent) {
	if r == nil || e == nil {
		return
	}
	r.NoteDatagramProtocol(e.Domain, e.Source, e.Destination, e.Transport, e.Protocol, e.Status)
}

func ipEndpoints(network gopacket.SerializableLayer, payload int) (src, dst net.IP, size int) {
	switch ip := network.(type) {
	case *layers.IPv4:
		src, dst = ip.SrcIP, ip.DstIP
	case *layers.IPv6:
		src, dst = ip.SrcIP, ip.DstIP
	}
	return src, dst, ipLength(network, payload)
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

// observePacketDatagram feeds the datagram recorder from a decoded packet.
func (c *CaptureConfig) observePacketDatagram(packet gopacket.Packet) {
	r := c.flowRecords
	if r == nil || !r.HasHandlers() {
		return
	}
	r.ObservePacketDatagram(packet)
}
