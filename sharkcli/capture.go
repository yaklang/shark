package sharkcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/yaklang/shark/pcaputil"
)

type captureConfig struct {
	device, input, output, filter string
	snaplen, count                int
	duration                      time.Duration
	promisc                       bool
	ignoreEmbeddedSecrets         bool
	maxStreams, streamBytes       int
	tlsSecrets                    pcaputil.TLSSecretProvider
	decodeAs                      []pcaputil.CaptureOption
	initialDisplayFilter          string
	retentionPackets              int
	protocolHistoryMiB            int
	freezePacketFields            bool
	countOnly                     bool
	exportProtocolPublications    bool
	collectObjects                bool
}

func protocolHistoryBudget(packets int) (int, int) {
	// Size history with an explicitly enlarged offline packet window, with
	// hard ceilings. Defaults remain 80k PDUs/64 MiB.
	packets = max(20000, min(packets, 100000))
	return min(256000, packets*4), int(min(int64(256<<20), int64(64<<20)*int64(packets)/20000))
}

type packetReader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
}

type captureSource struct {
	reader  packetReader
	file    *os.File
	bpf     pcaputil.NativeBPF
	filter  string
	bpfs    map[layers.LinkType]pcaputil.NativeBPF
	snaplen uint32
	handle  *pcaputil.PcapHandleWrapper
	name    string
	gateway string
	offline bool
	link    layers.LinkType
}

func openCapture(cfg captureConfig) (*captureSource, error) {
	var h *pcaputil.PcapHandleWrapper
	var err error
	name := cfg.input
	gateway := ""
	if cfg.input != "" {
		return openOffline(cfg.input, cfg.filter, cfg.ignoreEmbeddedSecrets)
	} else {
		name = cfg.device
		if name == "" {
			name, gateway, err = defaultCaptureInterface()
			if err != nil {
				return nil, fmt.Errorf("resolve default outbound interface: %w (choose one with --interface; see --list-interfaces)", err)
			}
		}
		name, err = pcaputil.IfaceNameToPcapIfaceName(name)
		if err != nil {
			return nil, fmt.Errorf("resolve capture interface: %w", err)
		}
		h, err = pcaputil.OpenIfaceLive(name, pcaputil.WithSnapLen(int32(cfg.snaplen)), pcaputil.WithPromisc(cfg.promisc), pcaputil.WithTimeout(100*time.Millisecond))
	}
	if err != nil {
		return nil, fmt.Errorf("open capture %q: %w (live capture requires capture permissions and libpcap/Npcap)", name, err)
	}
	if cfg.filter != "" {
		if err = h.SetBPFFilter(cfg.filter); err != nil {
			h.Close()
			return nil, fmt.Errorf("invalid capture BPF %q: %w", cfg.filter, err)
		}
	}
	return &captureSource{handle: h, reader: h, snaplen: uint32(cfg.snaplen), name: name, gateway: gateway, link: h.LinkType()}, nil
}
func (s *captureSource) Close() {
	if s.handle != nil {
		s.handle.Close()
	}
	if s.file != nil {
		_ = s.file.Close()
	}
}

// Use pcapgo for offline input: the dynamically loaded pcap implementation does
// not support all pcapng files. Link types are carried per packet.
func openOffline(name, filter string, ignoreSecrets ...bool) (_ *captureSource, result error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open capture: %w", err)
	}
	defer func() {
		if result != nil {
			_ = f.Close()
		}
	}()
	reader, err := pcaputil.NewCaptureReaderWithOptions(f, pcaputil.PcapReaderOptions{IgnoreEmbeddedSecrets: len(ignoreSecrets) > 0 && ignoreSecrets[0]})
	if err != nil {
		return nil, fmt.Errorf("read capture header: %w", err)
	}
	src := &captureSource{file: f, name: name, offline: true, reader: reader, link: reader.LinkType(), snaplen: reader.Snaplen(), filter: filter, bpfs: make(map[layers.LinkType]pcaputil.NativeBPF)}

	if filter != "" {
		src.bpf, err = pcaputil.CompileNativeBPF(bpfLinkType(src.link), int(src.snaplen), filter)
		if err != nil {
			return nil, fmt.Errorf("invalid capture BPF %q: %w", filter, err)
		}
	}
	if src.bpf != nil {
		src.bpfs[src.link] = src.bpf
	}
	return src, nil
}

type capturedPacket struct {
	workerFieldProjection bool   // IPC values have normalized types; equality was decided by the parent.
	publicationPhase      string // Nonphysical, bounded JSON analysis record; never a captured frame.
	transportView         *packetTransportView
	physicalRecord        bool
	tcpFlowID             uint64
	tcpFlowDomain         pcaputil.CaptureDomain
	tcpFlowState          string
	tcpUnconfirmed        bool
	messageTransport      string
	messageSource         string
	messageDestination    string
	messageDomain         pcaputil.CaptureDomain
	conversationID        uint64
	conversationTransport string
	conversationDomain    pcaputil.CaptureDomain
	conversationDomainSet bool
	connectionStack       []string
	connectionDiagnostic  string
	opaqueTransport       bool
	presentation          packetPresentation
	reference             pcaputil.PacketReference
	events                []*pcaputil.ProtocolEvent
	// Only the bounded statistics queue holds the physical decode.
	physicalPacket        gopacket.Packet
	observedHeaders       []string
	observedPDUs          []map[string]any
	countOnly             bool
	publishedPDUs         []map[string]any
	observedFields        []pcaputil.DisplayFieldSnapshot
	objects               []*objectObservation
	filterObserver        *pcaputil.DisplayFilterObserver
	observedFieldBudget   int
	observedFieldsLimited bool
	fieldsAtObservation   bool
	eventIDs              []uint64
	history               *pcaputil.ProtocolInspector
	streamID              uint64
	application, evidence string
	number                uint64
	data                  []byte
	ci                    gopacket.CaptureInfo
	link                  layers.LinkType
}

type packetWriter interface {
	WritePacket(gopacket.CaptureInfo, []byte) error
}

type captureSession struct {
	streams       *streamStore
	packets       chan *capturedPacket
	done          chan struct{}
	cancel        context.CancelFunc
	err           error // Published by closing done.
	captured      atomic.Uint64
	bytes         atomic.Uint64
	skipped       atomic.Uint64
	kernelDropped atomic.Uint64
	stopOnce      sync.Once
}

func startCapture(parent context.Context, src *captureSource, cfg captureConfig, lossyDisplay bool) *captureSession {
	ctx, cancel := context.WithCancel(parent)
	queue := 2048
	if cfg.freezePacketFields || cfg.exportProtocolPublications {
		queue = 64
	} // bounded field snapshots backpressure plain/JSON output
	if cfg.collectObjects {
		queue = 1
	} // body ownership shares capture backpressure
	s := &captureSession{packets: make(chan *capturedPacket, queue), done: make(chan struct{}), cancel: cancel, streams: newStreamStore(cfg.maxStreams, cfg.streamBytes)}
	s.streams.captureReplay = src.offline
	s.streams.countOnly = cfg.countOnly
	go func() {
		defer close(s.packets)
		defer close(s.done)
		defer cancel()
		s.err = s.capture(ctx, src, cfg, lossyDisplay)
	}()
	return s
}
func (s *captureSession) Stop()         { s.stopOnce.Do(s.cancel); <-s.done }
func (s *captureSession) result() error { <-s.done; return s.err }

func (s *captureSession) capture(ctx context.Context, src *captureSource, cfg captureConfig, lossyDisplay bool) (result error) {
	// A retained physical packet can contribute multiple carrier/inner PDUs.
	// Keep the default 20k packet window useful after a full-file replay while
	// bounding both observation count and retained structured/raw bytes.
	messages, bytes := protocolHistoryBudget(cfg.retentionPackets)
	if cfg.protocolHistoryMiB > 0 {
		bytes = cfg.protocolHistoryMiB << 20
	}
	var history *pcaputil.ProtocolInspector
	if !cfg.countOnly {
		history, _ = pcaputil.NewProtocolInspector(messages, bytes)
	}
	if s.streams != nil {
		s.streams.mu.Lock()
		s.streams.history = history
		s.streams.mu.Unlock()
	}
	var current *capturedPacket
	displayFilter, _ := pcaputil.CompileDisplayFilter(cfg.initialDisplayFilter)
	filterObserver := displayFilter.NewObserver()
	publishingClose := false
	// Duration expiry ends input, but the consumer still needs close diagnostics.
	// Explicit parent cancellation also cancels publication backpressure.
	publicationContext := ctx
	// Inspection must retain useful packets from imperfect captures. The engine
	// still reports gaps and never concatenates bytes across a missing range.
	options := append([]pcaputil.CaptureOption(nil), cfg.decodeAs...)
	if cfg.collectObjects {
		options = append(options,
			pcaputil.WithProtocolTFTPFileAutoAssembly(pcaputil.MaxTFTPFileBytes),
			pcaputil.WithProtocolFTPFileAssembly(pcaputil.MaxFTPFileBytes),
		)
	}
	if src.offline {
		options = append(options, pcaputil.WithCaptureReplayClock())
	}
	if cfg.countOnly {
		// Feed publishes the original physical packet after all protocol
		// callbacks. Reuse it for the domain and frame summary. The earlier
		// transport observer only requires the reader's section and interface.
		options = append(options, pcaputil.WithEveryPacket(func(p gopacket.Packet) {
			if current != nil && p != nil {
				current.physicalPacket = p
				current.reference.Domain = pcaputil.CapturePacketEvidence(p).Domain
			}
		}))
	}
	options = append(options, pcaputil.WithBeforeTransportPacket(func(packet gopacket.Packet) {
		if current != nil {
			current.observeTransportHeader(packet)
		}
	}))
	options = append(options, pcaputil.WithTCPReassemblyOptions(pcaputil.TCPReassemblyOptions{AllowIncomplete: true, Stream: true}), pcaputil.WithTLSSecrets(cfg.tlsSecrets), pcaputil.WithOnTrafficFlowCreated(func(flow *pcaputil.TrafficFlow) {
		if s.streams != nil {
			s.streams.nativeCreated(flow)
		}
	}), pcaputil.WithOnTrafficFlowOnDataFrameArrived(func(flow *pcaputil.TrafficFlow, conn *pcaputil.TrafficConnection, frame *pcaputil.TrafficFrame) {
		if s.streams != nil {
			s.streams.nativeData(flow, conn, frame)
		}
	}), pcaputil.WithOnTrafficFlowClosed(func(reason pcaputil.TrafficFlowCloseReason, flow *pcaputil.TrafficFlow) {
		if s.streams != nil {
			s.streams.nativeClosed(reason, flow)
		}
	}), pcaputil.WithOnTrafficFlowPacket(func(flow *pcaputil.TrafficFlow, conn *pcaputil.TrafficConnection, refs []pcaputil.PacketReference, ts time.Time) {
		if current != nil {
			for _, ref := range refs {
				if ref.Number == current.reference.Number {
					current.tcpFlowID = flow.Index // Copy a scalar; never retain the pooled flow.
					current.tcpFlowDomain = flow.CaptureDomain()
					break
				}
			}
		}
		if s.streams != nil {
			s.streams.nativePacket(flow, conn, refs, ts, current)
		}
	}), pcaputil.WithOnProtocolMessage(func(e *pcaputil.ProtocolEvent) {
		if history != nil {
			history.OnEvent(e)
		}
		if s.streams != nil {
			s.streams.observeProtocol(e)
		}
		if current != nil {
			if cfg.collectObjects {
				for _, observation := range observedObjects(e) {
					current.objects = append(current.objects, observation)
				}
			}
			current.history = history
			contributes := false
			// Time-based flushing can emit events from another flow. Only an
			// event with this packet among its contributors may label its row.
			for _, ref := range e.SourceBytes.PacketRefs {
				// CLI record numbers are global across sections/interfaces. Outer
				// fragment reassembly can add a proven tunnel domain to this same
				// record; exact domain equality would hide its completed PDU.
				if ref.Number == current.reference.Number {
					contributes = true
					recordProtocolConversation(current, e)
					if current.fieldsAtObservation {
						current.recordObservedPDU(e)
					}
					if history != nil && len(current.eventIDs) < 128 {
						current.eventIDs = append(current.eventIDs, e.ID)
					}
					current.presentation.add(e)
					if cfg.countOnly && current.presentation.networkRefused && len(current.observedHeaders) == 0 {
						current.observedHeaders = presentationNetworkHeaders(current.presentation, []*pcaputil.ProtocolEvent{e})
					}
					if (e.Status == "decoded" || e.Status == "deferred" || protectedSSHEvent(e) || protectedConversationEvent(e)) && (e.Transport == "tcp" || e.Transport == "udp") {
						current.messageTransport, current.messageSource, current.messageDestination = e.Transport, e.Source, e.Destination
						current.messageDomain = e.Domain
					}
					break
				}
			}
			if current.fieldsAtObservation && !contributes {
				// Filling a TCP hole may release complete PDUs whose bytes all
				// belong to previously exported rows. Time-based flushes can also
				// publish another flow. Preserve these separately without labeling
				// this packet or inventing it as one of their byte contributors.
				current.recordPublishedPDU(e)
			}
		} else if publishingClose && cfg.exportProtocolPublications {
			publication := &capturedPacket{publicationPhase: "capture_close", fieldsAtObservation: true, countOnly: cfg.countOnly, observedFieldBudget: observedPacketFieldBytes - 1024, filterObserver: filterObserver}
			publication.recordObservedPDU(e)
			if cfg.collectObjects {
				for _, observation := range observedObjects(e) {
					publication.objects = append(publication.objects, observation)
				}
			}
			select {
			case s.packets <- publication:
			case <-publicationContext.Done():
			}
		}
	}))
	analyzer, err := pcaputil.NewPacketAnalyzer(options...)
	if err != nil {
		return err
	}
	defer func() {
		current = nil
		publishingClose = true
		result = errors.Join(result, analyzer.Close())
		if s.streams != nil {
			s.streams.finish()
		}
	}()
	var writer packetWriter
	var ngWriter *pcapgo.NgWriter
	outputSnaplen := uint32(cfg.snaplen)
	if src.offline {
		outputSnaplen = src.snaplen
	}
	if outputSnaplen == 0 {
		outputSnaplen = defaultPcapngSnaplen
	}
	type outputDomain struct {
		domain pcaputil.CaptureDomain
		link   layers.LinkType
	}
	type outputInterface struct {
		index   int
		snaplen uint32
	}
	interfaces := make(map[outputDomain]outputInterface)
	var outputFile *os.File
	pcapngOutput := false
	if cfg.output != "" {
		// Exclusive creation also protects the input capture, including symlink/hardlink aliases.
		file, err := os.OpenFile(cfg.output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return fmt.Errorf("create output capture: %w", err)
		}
		outputFile = file
		defer func() {
			if err := file.Close(); result == nil {
				result = err
			}
		}()
		if strings.EqualFold(filepath.Ext(cfg.output), ".pcapng") {
			pcapngOutput = true
			defer func() {
				if ngWriter == nil && result == nil {
					initSnap := inputInterfaceSnaplen(src, gopacket.CaptureInfo{}, cfg)
					if initSnap == 0 || initSnap > defaultPcapngSnaplen {
						initSnap = defaultPcapngSnaplen
					}
					iface := pcapgo.DefaultNgInterface
					iface.LinkType = src.link
					iface.SnapLength = initSnap
					ng, err := pcapgo.NewNgWriterInterface(file, iface, pcapgo.DefaultNgWriterOptions)
					if err != nil {
						result = err
						return
					}
					ngWriter = ng
				}
				if ngWriter != nil {
					if err := ngWriter.Flush(); result == nil {
						result = err
					}
				}
			}()
		} else {
			p := pcapgo.NewWriterNanos(file)
			if err := p.WriteFileHeader(outputSnaplen, src.link); err != nil {
				return err
			}
			writer = p
		}
	}
	if cfg.duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.duration)
		defer cancel()
	}
	lastStats := time.Now()
	for {
		if ctx.Err() != nil {
			return nil
		}
		data, ci, err := src.reader.ReadPacketData()
		if !src.offline && src.handle != nil && time.Since(lastStats) >= time.Second {
			if stats, statsErr := src.handle.Stats(); statsErr == nil {
				s.kernelDropped.Store(uint64(stats.PacketsDropped))
			}
			lastStats = time.Now()
		}
		if errors.Is(err, pcaputil.ErrCaptureTimeout) {
			if s.streams != nil {
				s.streams.tick(time.Now())
			}
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(data) > 0 {
				return fmt.Errorf("read capture: %w", io.ErrUnexpectedEOF)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("read capture: %w", err)
		}
		link := src.link
		if reader, ok := src.reader.(*pcaputil.CaptureReader); ok {
			link = reader.LinkType()
		}
		if src.offline && src.filter != "" {
			bpf := src.bpfs[link]
			if bpf == nil {
				bpf, err = pcaputil.CompileNativeBPF(bpfLinkType(link), int(src.snaplen), src.filter)
				if err != nil {
					return fmt.Errorf("compile capture BPF for link %d: %w", link, err)
				}
				src.bpfs[link] = bpf
			}
			if !bpf.Matches(ci, data) {
				continue
			}
		}

		if pcapngOutput || writer != nil {
			outputInfo := ci
			outputInfo.InterfaceIndex = 0
			if pcapngOutput {
				baseSnap := inputInterfaceSnaplen(src, ci, cfg)
				neededSnap, err := pcapngSnaplenForPacket(baseSnap, len(data))
				if err != nil {
					return fmt.Errorf("write output capture: %w", err)
				}
				domain := pcaputil.CapturePacketReference(ci).Domain
				key := outputDomain{domain: domain, link: link}
				if ngWriter == nil {
					iface := pcapgo.DefaultNgInterface
					iface.LinkType = link
					iface.SnapLength = neededSnap
					ng, err := pcapgo.NewNgWriterInterface(outputFile, iface, pcapgo.DefaultNgWriterOptions)
					if err != nil {
						return fmt.Errorf("write output interface: %w", err)
					}
					ngWriter = ng
					writer = ng
					interfaces[key] = outputInterface{index: 0, snaplen: neededSnap}
					outputInfo.InterfaceIndex = 0
				} else {
					existing, ok := interfaces[key]
					if !ok || (existing.snaplen != 0 && uint64(len(data)) > uint64(existing.snaplen)) {
						idx, err := ngWriter.AddInterface(pcapgo.NgInterface{
							Name:                fmt.Sprintf("section-%d-interface-%d", domain.Section, domain.Interface),
							LinkType:            link,
							SnapLength:          neededSnap,
							TimestampResolution: 9,
						})
						if err != nil {
							return fmt.Errorf("write output interface: %w", err)
						}
						existing = outputInterface{index: idx, snaplen: neededSnap}
						interfaces[key] = existing
					}
					outputInfo.InterfaceIndex = existing.index
				}
			} else {
				if link != src.link {
					return fmt.Errorf("classic PCAP cannot represent link change %d to %d; use .pcapng output", src.link, link)
				}
				if uint64(len(data)) > uint64(outputSnaplen) {
					return fmt.Errorf("write output capture: packet length %d exceeds PCAP snaplen %d", len(data), outputSnaplen)
				}
			}
			if err := writer.WritePacket(outputInfo, data); err != nil {
				return fmt.Errorf("write output capture: %w", err)
			}
		}
		n := s.captured.Add(1)
		s.bytes.Add(uint64(len(data)))
		ref := pcaputil.CapturePacketReference(ci)
		if ref.Number == 0 {
			ref.Number = n
		}
		if !cfg.countOnly {
			ref.Domain = pcaputil.PacketDomain(data, ci, link)
		}
		packet := &capturedPacket{physicalRecord: true, countOnly: cfg.countOnly, number: ref.Number, data: data, ci: ci, link: link, history: history, reference: ref, filterObserver: filterObserver}
		if cfg.freezePacketFields {
			packet.fieldsAtObservation = true
			packet.observedFieldBudget = observedPacketFieldBytes - 1024
		}
		current = packet
		if err := analyzer.Feed(data, ci, link); err != nil {
			return err
		}
		if s.streams != nil {
			s.streams.attachNative(packet)
			s.streams.annotate(packet)
		}
		current = nil
		if packet.conversationID != 0 && len(packet.connectionStack) == 0 {
			packet.connectionStack = append([]string(nil), packet.presentation.stack...)
		}
		if lossyDisplay && !src.offline {
			s.enqueueLatest(packet)
		} else {
			select {
			case s.packets <- packet:
			case <-ctx.Done():
				return nil
			}
		}
		if cfg.count > 0 && n >= uint64(cfg.count) {
			return nil
		}
	}
}

// Keep the newest window under load. Discarding the incoming packet made the
// old UI perpetually lag behind live traffic when its queue filled up.
func (s *captureSession) enqueueLatest(packet *capturedPacket) {
	select {
	case s.packets <- packet:
		return
	default:
	}
	select {
	case <-s.packets:
		s.skipped.Add(1)
	default:
	}
	select {
	case s.packets <- packet:
	default:
		s.skipped.Add(1)
	}
}

const (
	defaultPcapngSnaplen uint32 = 262144
	maxPcapngBlockBytes  int    = 16 << 20
	maxPcapngPacketBytes int    = maxPcapngBlockBytes - 32
)

func inputInterfaceSnaplen(src *captureSource, ci gopacket.CaptureInfo, cfg captureConfig) uint32 {
	if !src.offline {
		if cfg.snaplen > 0 {
			return uint32(cfg.snaplen)
		}
		return defaultPcapngSnaplen
	}
	if reader, ok := src.reader.(*pcaputil.CaptureReader); ok {
		if ng := reader.NG(); ng != nil {
			if iface, err := ng.Interface(ci.InterfaceIndex); err == nil && iface.SnapLength > 0 {
				return iface.SnapLength
			}
			return defaultPcapngSnaplen
		}
	}
	if src.snaplen > 0 {
		return src.snaplen
	}
	return defaultPcapngSnaplen
}

func pcapngSnaplenForPacket(baseSnaplen uint32, packetLen int) (uint32, error) {
	if packetLen > maxPcapngPacketBytes {
		return 0, fmt.Errorf("packet length %d exceeds pcapng block limit %d", packetLen, maxPcapngPacketBytes)
	}
	if baseSnaplen == 0 || baseSnaplen > defaultPcapngSnaplen {
		baseSnaplen = defaultPcapngSnaplen
	}
	if uint64(packetLen) <= uint64(baseSnaplen) {
		return baseSnaplen, nil
	}
	if uint64(packetLen) <= uint64(defaultPcapngSnaplen) {
		return defaultPcapngSnaplen, nil
	}
	// libpcap rejects non-zero pcapng interface snaplens above 262144, while
	// snaplen 0 is unlimited per the pcapng specification and accepted by both
	// libpcap and pcapio.
	return 0, nil
}

// libpcap consumes DLT_RAW (12), while capture files record LINKTYPE_RAW (101).
func bpfLinkType(link layers.LinkType) layers.LinkType {
	if link == layers.LinkTypeRaw {
		return layers.LinkType(12)
	}
	return link
}
