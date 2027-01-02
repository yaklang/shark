package flowrecord

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/gopacket/gopacket/layers"
)

// CommunityID returns the Community ID v1 hash (seed 0) of a flow. Only
// one-way ICMP messages are directional. For ICMP and ICMPv6 pass the
// type as sport and the code as dport.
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

// TransportName returns the lowercase transport name used in FlowRecord.
func TransportName(proto layers.IPProtocol) string { return transportName(proto) }

// IPLength returns the packet length declared by an IP header.
func IPLength(network interface{}, payload int) int {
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

// IPEndpoints returns the addresses and declared length of an IP layer.
func IPEndpoints(network interface{}, payload int) (src, dst net.IP, size int) {
	switch ip := network.(type) {
	case *layers.IPv4:
		src, dst = ip.SrcIP, ip.DstIP
	case *layers.IPv6:
		src, dst = ip.SrcIP, ip.DstIP
	}
	return src, dst, IPLength(network, payload)
}
