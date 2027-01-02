package reassembly

import (
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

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

const tcpSYNFlag = 2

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
