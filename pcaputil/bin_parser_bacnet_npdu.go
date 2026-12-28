package pcaputil

import (
	"encoding/binary"
	"net"
)

// readRoutes reads the NPDU destination (DNET, DLEN, DADR), source (SNET,
// SLEN, SADR) and hop count selected by the control octet (ASHRAE 135 clause
// 6.2) of the NPDU w and returns the offset of the APDU or NSDU that follows.
func (out *bacnetIPEnvelope) readRoutes(w []byte) (int, bool) {
	at, ok := 2, true
	control := w[1]
	if control&0x20 != 0 {
		// DNET 0xFFFF is a global broadcast and DLEN 0 a broadcast on DNET.
		out.dnet, out.dadr, at, ok = bacnetNPDUAddress(w, at)
		if !ok || out.dnet == 0 {
			return 0, false
		}
	}
	if control&0x08 != 0 {
		// A source is one station on one network: SLEN 0 is invalid.
		out.snet, out.sadr, at, ok = bacnetNPDUAddress(w, at)
		if !ok || out.snet == 0 || out.snet == 0xffff || len(out.sadr) == 0 {
			return 0, false
		}
	}
	if control&0x20 != 0 {
		// Routers discard a message whose hop count reaches zero.
		if at >= len(w) || w[at] == 0 {
			return 0, false
		}
		out.hopCount = w[at]
		at++
	}
	return at, true
}

func bacnetNPDUAddress(w []byte, at int) (uint16, []byte, int, bool) {
	if len(w)-at < 3 {
		return 0, nil, 0, false
	}
	network, n := binary.BigEndian.Uint16(w[at:]), int(w[at+2])
	at += 3
	if n > bacnetMaxMACLength || n > len(w)-at {
		return 0, nil, 0, false
	}
	return network, w[at : at+n], at + n, true
}

var bacnetNetworkMessageNames = [...]string{
	"Who-Is-Router-To-Network",
	"I-Am-Router-To-Network",
	"I-Could-Be-Router-To-Network",
	"Reject-Message-To-Network",
	"Router-Busy-To-Network",
	"Router-Available-To-Network",
	"Initialize-Routing-Table",
	"Initialize-Routing-Table-Ack",
	"Establish-Connection-To-Network",
	"Disconnect-Connection-To-Network",
	"Challenge-Request",
	"Security-Payload",
	"Security-Response",
	"Request-Key-Update",
	"Update-Key-Set",
	"Update-Distribution-Key",
	"Request-Master-Key",
	"Set-Master-Key",
	"What-Is-Network-Number",
	"Network-Number-Is",
}

// Messages carrying exactly one network number: body length and its offset.
var bacnetSingleNetworkMessages = map[uint8][2]int{
	0x02: {3, 0}, // DNET, performance index
	0x03: {3, 1}, // reject reason, DNET
	0x08: {3, 0}, // DNET, termination time
	0x09: {2, 0}, // DNET
	0x13: {3, 0}, // network number, configured flag
}

// readNetworkMessage admits a network-layer message whose body has the
// layout its type defines, and keeps the network numbers it names.
// Reserved types 0x14-0x7F are refused; proprietary types 0x80-0xFF
// carry a vendor ID before an opaque body; security messages stay opaque.
func (out *bacnetIPEnvelope) readNetworkMessage(nsdu []byte, maxElements int) bool {
	t, body := nsdu[0], nsdu[1:]
	out.messageType, out.nsdu = t, body
	if shape, ok := bacnetSingleNetworkMessages[t]; ok {
		if len(body) != shape[0] {
			return false
		}
		out.networks = []uint16{binary.BigEndian.Uint16(body[shape[1]:])}
		return true
	}
	switch {
	case t == 0x00: // optional DNET
		return len(body) <= 2 && out.readNetworkList(body, maxElements)
	case t == 0x01: // one or more DNETs
		return len(body) >= 2 && out.readNetworkList(body, maxElements)
	case t == 0x04 || t == 0x05: // DNETs, empty meaning all
		return out.readNetworkList(body, maxElements)
	case t == 0x06 || t == 0x07:
		return out.readRoutingTable(body, maxElements)
	case t == 0x12:
		return len(body) == 0
	case t <= 0x11:
		return true
	case t >= 0x80:
		return len(body) >= 2
	}
	return false
}

func (out *bacnetIPEnvelope) readNetworkList(b []byte, maxElements int) bool {
	if len(b)%2 != 0 || len(b)/2 > maxElements {
		return false
	}
	for ; len(b) > 0; b = b[2:] {
		out.networks = append(out.networks, binary.BigEndian.Uint16(b))
	}
	return true
}

// Number of ports, then per port DNET, port ID, info length and info.
func (out *bacnetIPEnvelope) readRoutingTable(b []byte, maxElements int) bool {
	if len(b) == 0 || int(b[0]) > maxElements {
		return false
	}
	ports := int(b[0])
	for b = b[1:]; ports > 0; ports-- {
		if len(b) < 4 || len(b)-4 < int(b[3]) {
			return false
		}
		out.networks = append(out.networks, binary.BigEndian.Uint16(b))
		b = b[4+int(b[3]):]
	}
	return len(b) == 0
}

// projectBACnetNPDU adds the routing and network-layer observations of a
// routed or network-layer NPDU. A local APDU adds nothing.
func projectBACnetNPDU(out map[string]any, envelope bacnetIPEnvelope) {
	control := envelope.npduControl
	if control&0x20 != 0 {
		out["Destination Network"] = envelope.dnet
		if len(envelope.dadr) > 0 {
			out["Destination MAC"] = net.HardwareAddr(envelope.dadr).String()
		}
		out["Hop Count"] = envelope.hopCount
	}
	if control&0x08 != 0 {
		out["Source Network"] = envelope.snet
		out["Source MAC"] = net.HardwareAddr(envelope.sadr).String()
	}
	if control&0x80 == 0 {
		return
	}
	t := envelope.messageType
	out["Network Message Type"] = t
	if int(t) < len(bacnetNetworkMessageNames) {
		out["Network Message"] = bacnetNetworkMessageNames[t]
	}
	if t >= 0x80 {
		out["Network Message Vendor ID"] = binary.BigEndian.Uint16(envelope.nsdu)
	}
	if t == 0x03 {
		out["Reject Reason"] = envelope.nsdu[0]
	}
	if len(envelope.networks) > 0 {
		out["Networks"] = append([]uint16(nil), envelope.networks...)
	}
}
