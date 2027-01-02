package pcaputil

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// PacketAnalyzer feeds native packets into the same reassembly and protocol
// engine used by ReplayPcap. Calls (including Close) are serialized. Callbacks
// must not call back into this analyzer. Returned events own their data.
type PacketAnalyzer struct {
	mu      sync.Mutex
	conf    *CaptureConfig
	pool    *TrafficPool
	cancel  context.CancelFunc
	decoder offlineDecoder
	number  uint64
	closed  bool
}

func NewPacketAnalyzer(options ...CaptureOption) (*PacketAnalyzer, error) {
	c := NewDefaultConfig()
	for _, o := range options {
		if err := o(c); err != nil {
			return nil, err
		}
	}
	if c.normalizePcapLength || c.ignoreEmbeddedSecrets || c.captureBuffer > 0 || c.BPFFilter != "" || c.Filename != "" || len(c.Device) != 0 || len(c.DeviceAdapter) != 0 || c.deviceAdapter != nil || c.outputFile != "" || c.Output != nil || c.onNetInterfaceCreated != nil || c.mock != nil || c.DisableAssembly || c.EnableCache {
		return nil, fmt.Errorf("PacketAnalyzer does not support capture-source, BPF, recording, cache, or disabled-reassembly options")
	}
	if err := c.prepareBinParser(); err != nil {
		return nil, err
	}
	if c.reassemblyOptions.Stream && c.requiresFullStream {
		return nil, fmt.Errorf("TCP streaming cannot be combined with built-in HTTP/TLS parsers")
	}
	// Stream/session observers use the lightweight transport normalizer, while
	// protocol subscribers use the full BIN parser.
	if c.binParser == nil && c.transportNormalizer == nil {
		return nil, fmt.Errorf("PacketAnalyzer requires capture analysis")
	}
	parent := c.Context
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	c.Context = ctx
	p := newTrafficPool(ctx, c.tcpPoolOptions())
	bindCapture(p, c)
	p.SetCaptureAccountingAvailable(true)
	for _, init := range c.onPoolCreated {
		init(p)
	}
	p.StartWorkers()
	return &PacketAnalyzer{conf: c, pool: p, cancel: cancel, decoder: offlineDecoder{conf: c}}, nil
}

// ActiveFlows returns the number of open flows: TCP flows in the reassembly
// table that have not closed, plus the non-TCP flows awaiting their flow
// record (tracked only with WithOnFlowRecord). It may be called from any
// goroutine, concurrently with Feed, and does not block.
func (a *PacketAnalyzer) ActiveFlows() int {
	n := a.pool.OpenFlows()
	if r := a.conf.flowRecords; r != nil {
		n += r.Active()
	}
	return int(n)
}

func (a *PacketAnalyzer) Feed(raw []byte, ci gopacket.CaptureInfo, link layers.LinkType) error {
	return a.feed(raw, ci, link, nil)
}

// FeedWithReference feeds one capture record using the caller's physical packet
// identity. Offline import uses this to keep packets.id and PCAPNG
// section/interface domains identical across the capture and protocol indexes.
// Feed remains the native-capture entry and assigns sequential record numbers.
func (a *PacketAnalyzer) FeedWithReference(raw []byte, ci gopacket.CaptureInfo, link layers.LinkType, ref PacketReference) error {
	if ref.Number == 0 {
		return fmt.Errorf("capture packet reference number is required")
	}
	return a.feed(raw, ci, link, &ref)
}

func (a *PacketAnalyzer) feed(raw []byte, ci gopacket.CaptureInfo, link layers.LinkType, ref *PacketReference) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return fmt.Errorf("packet analyzer closed")
	}
	if err := a.conf.Context.Err(); err != nil {
		return err
	}
	if ci.CaptureLength != len(raw) || ci.Length < len(raw) || len(raw) > maxCaptureBlock {
		return fmt.Errorf("invalid capture lengths")
	}
	e := evidenceFrom(ci)
	if ref != nil {
		e.Ref = *ref
	}
	if e.Ref.Number == 0 {
		a.number++
		e.Ref.Number = a.number
	} else if e.Ref.Number > a.number {
		a.number = e.Ref.Number
	}
	a.pool.ObserveCaptureInfo(len(raw), ci)
	a.decoder.link = link
	if len(a.conf.onEveryPacket) > 0 || a.conf.Debug {
		// EveryPacket may retain the original, including lazily decoded bytes.
		ci = withEvidence(ci, e)
		packet := gopacket.NewPacket(raw, captureLinkDecoder(link), gopacket.DecodeOptions{Lazy: true, NoCopy: false, DecodeStreamsAsDatagrams: a.conf.binParser == nil})
		packet.Metadata().CaptureInfo = ci
		a.conf.packetHandler(a.conf.Context, packet)
	} else if len(a.conf.beforeTransportPacket) > 0 {
		a.decoder.feedPacket(a.conf.Context, raw, withEvidence(ci, e))
	} else {
		a.decoder.feedWithEvidence(a.conf.Context, raw, ci, e)
	}
	return a.pool.Err()
}
func (a *PacketAnalyzer) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	a.closed = true
	a.pool.Close()
	a.cancel()
	if a.conf.onReassemblyStats != nil {
		a.conf.onReassemblyStats(a.pool.Stats())
	}
	return errors.Join(a.pool.Err(), a.conf.finishBinParser())
}
