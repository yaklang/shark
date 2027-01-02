package pcapio

import (
	"fmt"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// CaptureDomain is part of connection identity, not an endpoint role.
// Encapsulation records observed VLAN/tunnel identifiers outer-to-inner.
type CaptureDomain struct {
	Section       uint32
	Interface     int
	Encapsulation string
}

// PacketReference identifies a physical capture record.
type PacketReference struct {
	Number uint64
	Domain CaptureDomain
}

// ByteSource identifies logical bytes. Packet references identify contributors;
// they do not invent offsets for decrypted or reassembled fields.
type ByteSource struct {
	Kind       string
	SHA256     string
	ParentPDU  uint64
	ParentPDUs []uint64
	PacketRefs []PacketReference
	// CompletedIn is the latest numbered byte contributor of a complete
	// decoded observation, not necessarily the frame where another dissector
	// chooses to display it or the later time when context became available.
	CompletedIn *PacketReference `json:",omitempty"`
	// Some network observations keep the entire (possibly decapsulated) packet
	// as Raw. When ProtocolLength is nonzero this is the exact protocol input
	// within those logical bytes, excluding link headers and link padding.
	ProtocolOffset int `json:",omitempty"`
	ProtocolLength int `json:",omitempty"`
}

// CaptureEvidence is stored inside gopacket.CaptureInfo.AncillaryData. It
// carries per-frame provenance across decoders without requiring an extra map.
type CaptureEvidence struct {
	// ByteSourceKind overrides the default captured/reassembled byte source kind.
	ByteSourceKind string
	// CarrierLayers lists tunnel carrier layer names applied to the frame.
	CarrierLayers []string
	// Parents records logical parent PDU ids for reassembled evidence.
	Parents []uint64
	// CarrierOwned marks references that retain their physical domains after
	// pseudowire normalization.
	CarrierOwned bool
	// Header layers removed by validated tunnel normalization / IP reassembly.
	NetworkPrefix        []gopacket.LayerType
	NetworkPrefixLimited bool
	// TCPMissingTail is a validated captured TCP payload suffix; no invented bytes.
	TCPMissingTail uint32
	// TCPACK is the ACK on this byte contributor, never a later packet's ACK.
	TCPACK      uint32
	TCPACKKnown bool
	// VLAN is the outermost 802.1Q ID of the captured packet.
	VLAN uint16
	// Ref identifies this capture record; Refs includes reassembly contributors.
	Ref  PacketReference
	Refs []PacketReference
	// IPv6Fragment applies to the current IP packet, not an outer tunnel carrier.
	IPv6Fragment bool
	// NormalizedTunnels counts normalization across reconstructed fragment layers.
	NormalizedTunnels int
}

// EvidenceFrom extracts capture evidence from AncillaryData, defaulting the
// reference domain to the record's interface index.
func EvidenceFrom(ci gopacket.CaptureInfo) CaptureEvidence {
	for _, v := range ci.AncillaryData {
		if e, ok := v.(CaptureEvidence); ok {
			return e
		}
	}
	return CaptureEvidence{Ref: PacketReference{Domain: CaptureDomain{Interface: ci.InterfaceIndex}}}
}

// WithEvidence returns a copy of ci whose AncillaryData carries e as its sole
// CaptureEvidence value, preserving unrelated ancillary entries.
func WithEvidence(ci gopacket.CaptureInfo, e CaptureEvidence) gopacket.CaptureInfo {
	data := make([]interface{}, 0, len(ci.AncillaryData)+1)
	for _, v := range ci.AncillaryData {
		if _, ok := v.(CaptureEvidence); !ok {
			data = append(data, v)
		}
	}
	ci.AncillaryData = append(data, e)
	return ci
}

// CaptureEvidenceOf is a convenient alias for EvidenceFrom(ci).Ref.
func CapturePacketReference(ci gopacket.CaptureInfo) PacketReference {
	return EvidenceFrom(ci).Ref
}

// PacketEvidence extracts evidence for a decoded packet.
func PacketEvidence(packet gopacket.Packet) CaptureEvidence {
	if packet == nil || packet.Metadata() == nil {
		return CaptureEvidence{}
	}
	e := EvidenceFrom(packet.Metadata().CaptureInfo)
	applyStandardPacketEvidence(packet, &e)
	return e
}

// CapturePacketReferences returns the record identity and contributors carried
// by packet metadata. The returned slice is owned by the caller.
func CapturePacketReferences(packet gopacket.Packet) []PacketReference {
	if packet == nil || packet.Metadata() == nil {
		return nil
	}
	e := EvidenceFrom(packet.Metadata().CaptureInfo)
	if len(e.Refs) > 0 {
		return append([]PacketReference(nil), e.Refs...)
	}
	if e.Ref.Number == 0 {
		return nil
	}
	return []PacketReference{e.Ref}
}

// PacketDomain returns the observed capture section/interface and standard
// tunnel domain for a raw record.
func PacketDomain(raw []byte, ci gopacket.CaptureInfo, link layers.LinkType) CaptureDomain {
	p := gopacket.NewPacket(raw, link, gopacket.Default)
	if p == nil {
		return CaptureDomain{Interface: ci.InterfaceIndex}
	}
	p.Metadata().CaptureInfo = ci
	return PacketEvidence(p).Ref.Domain
}

func applyStandardPacketEvidence(packet gopacket.Packet, e *CaptureEvidence) {
	var network gopacket.NetworkLayer
	var ethernet *layers.Ethernet
	outer := func(directional bool) string {
		if network == nil {
			return ""
		}
		src, dst := network.NetworkFlow().Endpoints()
		a, b := src.String(), dst.String()
		if directional {
			return a + ">" + b
		}
		if a > b {
			a, b = b, a
		}
		return a + "~" + b
	}
	for _, l := range packet.Layers() {
		if n, ok := l.(gopacket.NetworkLayer); ok {
			network = n
		}
		switch v := l.(type) {
		case *layers.Ethernet:
			ethernet = v
		case *layers.LinuxSLL, *layers.LinuxSLL2:
			ethernet = nil
		case *layers.PPPoE:
			if ethernet != nil && len(ethernet.SrcMAC) == 6 && len(ethernet.DstMAC) == 6 {
				src, dst := ethernet.SrcMAC.String(), ethernet.DstMAC.String()
				if src > dst {
					src, dst = dst, src
				}
				e.Ref.Domain.Encapsulation += fmt.Sprintf("/pppoe:%s~%s:%d", src, dst, v.SessionId)
			} else {
				e.Ref.Domain.Encapsulation += fmt.Sprintf("/pppoe:%d", v.SessionId)
			}
		case *layers.IPv6:
			if v.NextHeader == layers.IPProtocolIPv4 || v.NextHeader == layers.IPProtocolIPv6 {
				e.Ref.Domain.Encapsulation += fmt.Sprintf("/ip6-tunnel:%s:%d", outer(false), v.NextHeader)
			}
		case *layers.Dot1Q:
			e.Ref.Domain.Encapsulation += fmt.Sprintf("/vlan:%d", v.VLANIdentifier)
		case *layers.VXLAN:
			if len(v.LayerContents()) >= 7 {
				e.Ref.Domain.Encapsulation += fmt.Sprintf("/vxlan:%s:%d", outer(false), v.VNI)
			}
		case *layers.GRE:
			e.Ref.Domain.Encapsulation += fmt.Sprintf("/gre:%s:%d", outer(false), v.Key)
		case *layers.Geneve:
			e.Ref.Domain.Encapsulation += fmt.Sprintf("/geneve:%s:%d", outer(false), v.VNI)
		case *layers.IPv4:
			if v.FragOffset == 0 && v.Flags&layers.IPv4MoreFragments == 0 && (v.Protocol == layers.IPProtocolIPv4 || v.Protocol == layers.IPProtocolIPv6) {
				proto := "/ipip:"
				if v.Protocol == layers.IPProtocolIPv6 {
					proto = "/6in4:"
				}
				e.Ref.Domain.Encapsulation += proto + outer(false)
			}
		}
	}
}

// PreserveNetworkPrefix records header layer names through until and returns
// whether the bounded projection remained complete.
func (e *CaptureEvidence) PreserveNetworkPrefix(packet gopacket.Packet, until gopacket.Layer) {
	if e.NetworkPrefixLimited {
		return
	}
	prefix := append([]gopacket.LayerType(nil), e.NetworkPrefix...)
	for _, layer := range packet.Layers() {
		if layer == until {
			break
		}
		if layer.LayerType() == gopacket.LayerTypePayload || layer.LayerType() == gopacket.LayerTypeDecodeFailure {
			continue
		}
		if len(prefix) >= 128 {
			e.NetworkPrefix = nil
			e.NetworkPrefixLimited = true
			return
		}
		prefix = append(prefix, layer.LayerType())
	}
	e.NetworkPrefix = prefix
}

// CapturePacketEvidence returns the packet's observed packet reference.
func CapturePacketEvidence(packet gopacket.Packet) PacketReference {
	return PacketEvidence(packet).Ref
}
