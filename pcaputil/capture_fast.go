package pcaputil

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark/internal/log"
	"github.com/yaklang/shark/internal/utils"
)

// gopacket declares LINKTYPE_IPV4/IPV6 but does not register their decoders.
// Select the explicit network decoder locally, preserving the recorded link
// type and avoiding process-wide changes to the dependency's metadata table.
func captureLinkDecoder(link layers.LinkType) gopacket.Decoder {
	switch link {
	case layers.LinkTypeEthernet, layers.LinkTypeLinuxSLL, layers.LinkTypeLinuxSLL2, layers.LinkTypeRaw, layers.LinkTypeNull, layers.LinkTypeLoop:
		return captureCarrierDecoder{inner: link}
	case layers.LinkType(274): // LINKTYPE_ETHERNET_MPACKET
		return captureMPacketDecoder{}
	case layers.LinkType(192): // LINKTYPE_PPI, selected version0 Ethernet profile
		return capturePPIDecoder{}
	case layers.LinkType(104): // LINKTYPE_C_HDLC
		return captureCarrierDecoder{inner: captureCiscoHDLCDecoder{}}
	case layers.LinkType(227): // LINKTYPE_CAN_SOCKETCAN
		return socketCANDecoder{}
	case layers.LinkTypeIPv4:
		return captureCarrierDecoder{inner: layers.LayerTypeIPv4}
	case layers.LinkTypeIPv6:
		return captureCarrierDecoder{inner: layers.LayerTypeIPv6}
	default:
		return link
	}
}

func (c *CaptureConfig) emitUDPDatagramFromPacket(packet gopacket.Packet) {
	var srcIP, dstIP string
	var udp *layers.UDP
	for _, layer := range packet.Layers() {
		if network, ok := layer.(gopacket.NetworkLayer); ok {
			srcIP, dstIP = network.NetworkFlow().Src().String(), network.NetworkFlow().Dst().String()
		}
		switch transport := layer.(type) {
		case *layers.UDP:
			udp = transport
		case *layers.TCP:
			udp = nil
		}
	}
	if udp == nil || srcIP == "" {
		return
	}
	refs := CapturePacketReferences(packet)
	if len(refs) == 0 {
		return
	}
	obs := UDPDatagramObservation{
		Refs:            refs,
		SourceIP:        srcIP,
		DestinationIP:   dstIP,
		SourcePort:      uint16(udp.SrcPort),
		DestinationPort: uint16(udp.DstPort),
		Length:          udp.Length,
		Payload:         udp.Payload,
		Truncated:       packet.Metadata().Truncated,
		Timestamp:       packet.Metadata().Timestamp,
	}
	for _, h := range c.onUDPDatagram {
		h(obs)
	}
}

// offlineDecoder reuses layer structs only when no caller can observe a packet.
// TrafficPool copies every byte that outlives Feed.
type offlineDecoder struct {
	conf      *CaptureConfig
	link      layers.LinkType
	ethernet  layers.Ethernet
	loopback  layers.Loopback
	ipv4      layers.IPv4
	ipv6      layers.IPv6
	tcp       layers.TCP
	udp       layers.UDP
	truncated bool
	vlanIDs   [2]uint16
	vlanDepth int
	vlanPath  string
}

func (d *offlineDecoder) SetTruncated() { d.truncated = true }

// Cache only the last tag stack. PCP and DEI do not identify a capture domain.
func (d *offlineDecoder) vlanIP() ([]byte, gopacket.LayerType, string) {
	data, kind := d.ethernet.Payload, d.ethernet.EthernetType
	var ids [2]uint16
	depth := 0
	for kind == layers.EthernetTypeDot1Q || kind == layers.EthernetTypeQinQ {
		if depth == len(ids) || len(data) < 4 {
			return nil, 0, ""
		}
		ids[depth] = binary.BigEndian.Uint16(data) & 0xfff
		depth++
		kind = layers.EthernetType(binary.BigEndian.Uint16(data[2:]))
		data = data[4:]
	}
	if kind != layers.EthernetTypeIPv4 && kind != layers.EthernetTypeIPv6 {
		return nil, 0, ""
	}
	if ids != d.vlanIDs || depth != d.vlanDepth {
		d.vlanIDs, d.vlanDepth = ids, depth
		var buf [2 * len("/vlan:4095")]byte
		path := buf[:0]
		for _, id := range ids[:depth] {
			path = strconv.AppendUint(append(path, "/vlan:"...), uint64(id), 10)
		}
		d.vlanPath = string(path)
	}
	return data, kind.LayerType(), d.vlanPath
}

// A complete Ethernet header always selects the Ethernet decoder. Without
// an original-packet observer, go straight to the native packet view instead
// of decoding all layers once just to discover the first layer's type.
func (d *offlineDecoder) feedPacket(ctx context.Context, raw []byte, ci gopacket.CaptureInfo) bool {
	raw = raw[:len(raw):len(raw)]
	var packet gopacket.Packet
	if n := d.conf.normalizer(); n != nil && d.link == layers.LinkTypeEthernet && len(raw) >= 14 {
		packet = newProtocolPacket(raw, ci, layers.LayerTypeEthernet, n.datagramDecodeAs)
		d.conf.handlePacket(packet, true)
	} else {
		packet = gopacket.NewPacket(raw, captureLinkDecoder(d.link), gopacket.DecodeOptions{Lazy: true, NoCopy: true, DecodeStreamsAsDatagrams: d.conf.binParser == nil})
		packet.Metadata().CaptureInfo = ci
		d.conf.packetHandler(ctx, packet)
	}
	_, tcp := packet.TransportLayer().(*layers.TCP)
	return tcp
}

func (d *offlineDecoder) feed(ctx context.Context, raw []byte, ci gopacket.CaptureInfo) bool {
	return d.feedWithEvidence(ctx, raw, ci, evidenceFrom(ci))
}

// The internal TCP path carries evidence by value; only observable packet
// metadata materializes an owned AncillaryData slice.
func (d *offlineDecoder) feedWithEvidence(ctx context.Context, raw []byte, ci gopacket.CaptureInfo, evidence captureEvidence) (decoded bool) {
	feeding := false
	d.truncated = false
	// Match packetHandler's callback isolation on the regular packet path.
	defer func() {
		if err := recover(); err != nil {
			if !feeding {
				d.conf.trafficPool.malformedPacket(fmt.Sprintf("malformed packet decoder panic: %v", err))
			} else {
				decoded = true // accounted separately as a callback panic
				d.conf.trafficPool.notePanic(err)
				log.Errorf("TCP assembly callback panic: %v", err)
				utils.PrintCurrentGoroutineRuntimeStack()
			}
		}
	}()
	if d.conf.DisableAssembly {
		return true
	}
	if d.link == 227 && len(raw) == 0 && d.conf.binParser != nil {
		d.conf.binParser.decodeCANRecord(raw, evidence, ci)
		return false
	}
	fallback := func() bool {
		feeding = true
		return d.feedPacket(ctx, raw, withEvidence(ci, evidence))
	}
	var network gopacket.SerializableLayer
	var ethernet *layers.Ethernet
	ipBytes := raw
	var next gopacket.LayerType
	var vlan string
	switch d.link {
	case layers.LinkTypeEthernet:
		if err := d.ethernet.DecodeFromBytes(raw, d); err != nil {
			d.conf.trafficPool.malformedPacket(err.Error())
			return
		}
		ethernet, ipBytes, next = &d.ethernet, d.ethernet.Payload, d.ethernet.NextLayerType()
		if ethernet.EthernetType == layers.EthernetTypeDot1Q || ethernet.EthernetType == layers.EthernetTypeQinQ {
			ipBytes, next, vlan = d.vlanIP()
		}
	case layers.LinkTypeLinuxSLL:
		if len(raw) >= 16 {
			et := layers.EthernetType(binary.BigEndian.Uint16(raw[14:16]))
			if et == layers.EthernetTypeIPv4 || et == layers.EthernetTypeIPv6 {
				ipBytes, next = raw[16:], et.LayerType()
			}
		}
	case layers.LinkTypeLinuxSLL2:
		if len(raw) >= 20 {
			et := layers.EthernetType(binary.BigEndian.Uint16(raw[0:2]))
			if et == layers.EthernetTypeIPv4 || et == layers.EthernetTypeIPv6 {
				ipBytes, next = raw[20:], et.LayerType()
			}
		}
	case layers.LinkTypeNull, layers.LinkTypeLoop:
		if err := d.loopback.DecodeFromBytes(raw, d); err != nil {
			d.conf.trafficPool.malformedPacket(err.Error())
			return
		}
		ipBytes, next = d.loopback.Payload, d.loopback.NextLayerType()
	case layers.LinkTypeIPv4:
		next = layers.LayerTypeIPv4
	case layers.LinkTypeIPv6:
		next = layers.LayerTypeIPv6
	case layers.LinkTypeRaw:
		if len(raw) > 0 {
			if raw[0]>>4 == 4 {
				next = layers.LayerTypeIPv4
			} else if raw[0]>>4 == 6 {
				next = layers.LayerTypeIPv6
			}
		}
	case layers.LinkType(104):
		if len(raw) >= ciscoHDLCHeaderLen {
			ipBytes = raw[ciscoHDLCHeaderLen:]
			next = layers.EthernetType(binary.BigEndian.Uint16(raw[2:4])).LayerType()
		}
	}
	var transport layers.IPProtocol
	var payload []byte
	switch next {
	case layers.LayerTypeIPv4:
		err := decodeProtocolIPv4(&d.ipv4, ipBytes, d)
		if err != nil {
			return fallback()
		}
		if d.ipv4.Version != 4 || d.truncated {
			return fallback()
		}
		if d.ipv4.FragOffset == 0 && d.ipv4.Flags&layers.IPv4MoreFragments == 0 {
			network, transport, payload = &d.ipv4, d.ipv4.Protocol, d.ipv4.Payload
		}
	case layers.LayerTypeIPv6:
		err := decodeProtocolIPv6(&d.ipv6, ipBytes, d)
		if err != nil {
			return fallback()
		}
		if d.ipv6.Version != 6 || d.truncated {
			return fallback()
		}
		network, transport, payload = &d.ipv6, d.ipv6.NextHeader, d.ipv6.Payload
		if d.ipv6.HopByHop != nil {
			transport = d.ipv6.HopByHop.NextHeader
		}
	}
	payload = payload[:len(payload):len(payload)]
	if transport == layers.IPProtocolTCP {
		if err := d.tcp.DecodeFromBytes(payload, d); err != nil {
			if vlan != "" {
				return fallback()
			}
			d.conf.trafficPool.malformedPacket(err.Error())
			return
		}
		if vlan != "" {
			evidence.Ref.Domain.Encapsulation += vlan
			evidence.vlan = d.vlanIDs[0]
		}
		feeding = true
		d.conf.trafficPool.feedEvidence(ethernet, network, &d.tcp, evidence, ci.Timestamp)
		return true
	}
	// A partial UDP header may still produce an incomplete event on the
	// packet path. Keep its diagnostics and tunnel admission there.
	if transport != layers.IPProtocolUDP || d.udp.DecodeFromBytes(payload, d) != nil {
		return fallback()
	}
	nl := network.(gopacket.NetworkLayer)
	// A UDP-only observer on the original untagged fast path sees the
	// outer datagram even for L2TPv3. Preserve that subscription boundary.
	n := d.conf.binParser
	if n == nil && (vlan != "" || len(d.conf.onUDPDatagram) == 0) {
		n = d.conf.transportNormalizer
	}
	selected := n != nil && (n.datagramDecodeAs[uint16(d.udp.DstPort)] != "" || n.datagramDecodeAs[uint16(d.udp.SrcPort)] != "")
	gpe := d.udp.DstPort == 4790 && d.udp.DstPort.LayerType() == gopacket.LayerTypePayload && observedVXLANGPE(d.udp.LayerPayload())
	if !selected && (udpEncapsulation(d.udp.NextLayerType()) || gpe) {
		return fallback()
	}
	// Fallback decodes the tags itself. Commit the domain only after
	// all tunnel checks, including domain-scoped L2TPv3 admission.
	domain := evidence.Ref.Domain
	domain.Encapsulation += vlan
	if n != nil && n.l2tp3UDPNeedsPacket(nl, &d.udp, domain) {
		return fallback()
	}
	evidence.Ref.Domain = domain
	var outerVLAN uint16
	if vlan != "" {
		outerVLAN = d.vlanIDs[0]
	}
	src, dst, size := ipEndpoints(network, len(d.udp.Contents)+len(d.udp.Payload))
	d.conf.observeDatagram(evidence.Ref.Domain, outerVLAN, layers.IPProtocolUDP, src, dst, uint16(d.udp.SrcPort), uint16(d.udp.DstPort), size, ci.Timestamp)
	feeding = true
	// Account for fast-path UDP flows here, even without a protocol subscriber.
	if len(d.conf.onUDPDatagram) > 0 {
		refs := evidence.refs
		if len(refs) == 0 && evidence.Ref.Number != 0 {
			refs = []PacketReference{evidence.Ref}
		}
		if len(refs) > 0 {
			obs := UDPDatagramObservation{
				Refs:            refs,
				SourceIP:        nl.NetworkFlow().Src().String(),
				DestinationIP:   nl.NetworkFlow().Dst().String(),
				SourcePort:      uint16(d.udp.SrcPort),
				DestinationPort: uint16(d.udp.DstPort),
				Length:          d.udp.Length,
				Payload:         d.udp.Payload,
				Truncated:       d.truncated,
				Timestamp:       ci.Timestamp,
			}
			for _, h := range d.conf.onUDPDatagram {
				h(obs)
			}
		}
	}
	if d.conf.binParser != nil {
		if !d.conf.binParser.config.DisableCrossTransportSync {
			d.conf.trafficPool.synchronizeProtocolContext()
		}
		d.conf.binParser.datagramWithEvidence(nl, &d.udp, ci, d.truncated, evidence)
	}
	return false
}

func openOfflineFast(conf *CaptureConfig, ctx context.Context, handler *PcapHandleWrapper) error {
	d := offlineDecoder{conf: conf, link: handler.LinkType()}
	read := handler.handle.ZeroCopyReadPacketData
	// Classic pcap needs no native protocol processing. Amortize file reads in
	// Go and avoid a cgo transition per packet. Keep libpcap for pcapng, unusual
	// headers and callers that can configure the exposed native handle.
	if conf.onNetInterfaceCreated == nil && conf.BPFFilter == "" {
		if file, err := os.Open(conf.Filename); err == nil {
			defer file.Close()
			if reader, err := newClassicPcapReader(file); err == nil {
				// Older native backends expose only microsecond precision. Keep
				// their timestamp semantics when reading a nanosecond file.
				if reader.scale != 1 || handler.handle.Resolution() == gopacket.TimestampResolutionNanosecond {
					d.link = reader.link
					read = reader.read
				}
			}
		}
	}
	var number uint64
	for ctx.Err() == nil {
		// Consume the borrowed Go/native buffer before the next read invalidates it.
		raw, ci, err := read()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		number++
		evidence := captureEvidence{Ref: PacketReference{Number: number, Domain: CaptureDomain{Interface: ci.InterfaceIndex}}}
		conf.trafficPool.observeCaptureInfo(len(raw), ci)
		if conf.recorder != nil {
			if err := conf.recorder.write(raw, ci, d.link); err != nil {
				return err
			}
		}
		if conf.trafficPool.parallel != nil && conf.trafficPool.owner == nil && !conf.DisableAssembly {
			if key, ok, err := rawFlowKey(raw, d.link); err != nil {
				if conf.binParser != nil || conf.transportNormalizer != nil {
					d.feedWithEvidence(ctx, raw, ci, evidence)
				} else {
					conf.trafficPool.malformedPacket(err.Error())
				}
			} else if ok {
				conf.trafficPool.parallel.submit(workerPacket{data: raw, ts: ci.Timestamp, captureLength: ci.CaptureLength, originalLength: ci.Length, link: d.link, raw: true, key: key, evidence: evidence})
			} else if conf.binParser != nil || conf.transportNormalizer != nil {
				d.feedWithEvidence(ctx, raw, ci, evidence)
			}
		} else {
			d.feedWithEvidence(ctx, raw, ci, evidence)
		}
	}
	return nil
}
