package pcaputil

import (
	"encoding/binary"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark/reassembly"
)

func rawFlowKey(raw []byte, link layers.LinkType) (reassembly.FlowKey, bool, error) {
	if link == layers.LinkTypeEthernet && len(raw) >= 14 {
		kind, offset := binary.BigEndian.Uint16(raw[12:14]), 14
		for (kind == 0x8100 || kind == 0x88a8) && len(raw) >= offset+4 {
			kind = binary.BigEndian.Uint16(raw[offset+2 : offset+4])
			offset += 4
		}
		if kind == 0x88b8 || kind == 0x88ba || kind == 0x88a4 {
			return reassembly.FlowKey{}, false, nil
		}
		ip := raw[offset:]
		if kind == 0x0800 && len(ip) >= 20 && ip[9] == 6 && binary.BigEndian.Uint16(ip[6:8])&0x3fff == 0 {
			h := int(ip[0]&15) * 4
			if h >= 20 && len(ip) >= h+20 {
				key, ok := reassembly.NewFlowKey(ip[12:16], ip[16:20], binary.BigEndian.Uint16(ip[h:h+2]), binary.BigEndian.Uint16(ip[h+2:h+4]), false)
				return key, ok, nil
			}
		}
		if kind == 0x86dd && len(ip) >= 60 && ip[6] == 6 {
			key, ok := reassembly.NewFlowKey(ip[8:24], ip[24:40], binary.BigEndian.Uint16(ip[40:42]), binary.BigEndian.Uint16(ip[42:44]), true)
			return key, ok, nil
		}
	}
	packet := gopacket.NewPacket(raw, captureLinkDecoder(link), gopacket.DecodeOptions{Lazy: true, NoCopy: true, DecodeStreamsAsDatagrams: false})
	var network gopacket.NetworkLayer
	var tcp *layers.TCP
	for _, layer := range packet.Layers() {
		if inner, ok := layer.(gopacket.NetworkLayer); ok {
			network = inner
			tcp = nil
		}
		if inner, ok := layer.(*layers.TCP); ok {
			tcp = inner
		}
	}
	if tcp == nil && packet.TransportLayer() != nil {
		return reassembly.FlowKey{}, false, nil
	}
	if failure := packet.ErrorLayer(); failure != nil && !unsupportedNetworkDecode(packet) {
		return reassembly.FlowKey{}, false, failure.Error()
	}
	if tcp == nil {
		return reassembly.FlowKey{}, false, nil
	}
	switch ip := network.(type) {
	case *layers.IPv4:
		key, ok := reassembly.NewFlowKey(ip.SrcIP, ip.DstIP, uint16(tcp.SrcPort), uint16(tcp.DstPort), false)
		return key, ok, nil
	case *layers.IPv6:
		key, ok := reassembly.NewFlowKey(ip.SrcIP, ip.DstIP, uint16(tcp.SrcPort), uint16(tcp.DstPort), true)
		return key, ok, nil
	}
	return reassembly.FlowKey{}, false, nil
}
