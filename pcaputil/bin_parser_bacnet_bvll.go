package pcaputil

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
)

// BVLL function names of ASHRAE 135 Annex J.2, indexed by function code.
var bacnetBVLCFunctionNames = [...]string{
	"BVLC-Result",
	"Write-Broadcast-Distribution-Table",
	"Read-Broadcast-Distribution-Table",
	"Read-Broadcast-Distribution-Table-Ack",
	"Forwarded-NPDU",
	"Register-Foreign-Device",
	"Read-Foreign-Device-Table",
	"Read-Foreign-Device-Table-Ack",
	"Delete-Foreign-Device-Table-Entry",
	"Distribute-Broadcast-To-Network",
	"Original-Unicast-NPDU",
	"Original-Broadcast-NPDU",
	"Secure-BVLL",
}

// BVLC-Result codes (J.2.1.1): success, or the NAK of the function whose
// code is the result code shifted right by four.
var bacnetBVLCResultNames = map[uint16]string{
	0x0000: "Successful completion",
	0x0010: "Write-Broadcast-Distribution-Table NAK",
	0x0020: "Read-Broadcast-Distribution-Table NAK",
	0x0030: "Register-Foreign-Device NAK",
	0x0040: "Read-Foreign-Device-Table NAK",
	0x0050: "Delete-Foreign-Device-Table-Entry NAK",
	0x0060: "Distribute-Broadcast-To-Network NAK",
}

// readBVLL admits a BVLL message that carries no NPDU when its body has
// the exact layout its function defines. BDT and FDT entries are ten bytes.
func (out *bacnetIPEnvelope) readBVLL(maxElements int) bool {
	n := len(out.bvll)
	switch out.bvlcFunction {
	case 0x00:
		if n != 2 {
			return false
		}
		_, ok := bacnetBVLCResultNames[binary.BigEndian.Uint16(out.bvll)]
		return ok
	case 0x01, 0x03, 0x07:
		return n%10 == 0 && n/10 <= maxElements
	case 0x02, 0x06:
		return n == 0
	case 0x05:
		return n == 2
	case 0x08:
		return n == 6
	case 0x0c:
		// Secure-BVLL: an opaque security wrapper (clause 24.3), at least its
		// fifteen-byte header up to the timestamp and a sixteen-byte signature.
		return n >= 31
	}
	return false
}

// projectBACnetBVLL adds the observations of the BVLL header: the original
// source of a forwarded message, the virtual addresses of a BACnet/IPv6
// header, or the body of a management message.
func projectBACnetBVLL(out map[string]any, envelope bacnetIPEnvelope) {
	if envelope.origin != nil {
		out["Original Source Address"], out["Original Source Port"] = bacnetBIPAddress(envelope.origin)
	}
	if envelope.bvlcType == 0x82 {
		projectBACnetBVLL6(out, envelope)
		return
	}
	b := envelope.bvll
	switch envelope.bvlcFunction {
	case 0x00:
		code := binary.BigEndian.Uint16(b)
		out["Result Code"], out["Result"] = code, bacnetBVLCResultNames[code]
	case 0x01, 0x03:
		entries := make([]map[string]any, 0, len(b)/10)
		for ; len(b) > 0; b = b[10:] {
			address, port := bacnetBIPAddress(b[:6])
			entries = append(entries, map[string]any{"Address": address, "Port": port, "Mask": net.IP(b[6:10]).String()})
		}
		out["BDT Entries"] = entries
	case 0x05:
		out["Time-To-Live"] = binary.BigEndian.Uint16(b)
	case 0x07:
		entries := make([]map[string]any, 0, len(b)/10)
		for ; len(b) > 0; b = b[10:] {
			address, port := bacnetBIPAddress(b[:6])
			entries = append(entries, map[string]any{"Address": address, "Port": port, "Time-To-Live": binary.BigEndian.Uint16(b[6:]), "Time Remaining": binary.BigEndian.Uint16(b[8:])})
		}
		out["FDT Entries"] = entries
	case 0x08:
		out["FDT Entry Address"], out["FDT Entry Port"] = bacnetBIPAddress(b)
	}
}

// A B/IP address is a four-byte IPv4 address and a two-byte UDP port; a
// B/IPv6 address a sixteen-byte IPv6 address and the port.
func bacnetBIPAddress(b []byte) (string, uint16) {
	n := len(b) - 2
	address, _ := netip.AddrFromSlice(b[:n])
	return address.String(), binary.BigEndian.Uint16(b[n:])
}

func (envelope bacnetIPEnvelope) label() string {
	if envelope.bvlcType == 0x82 {
		return "BACnet/IPv6"
	}
	return "BACnet/IP"
}

func (envelope bacnetIPEnvelope) functionName() string {
	if envelope.bvlcType == 0x82 {
		return bacnetBVLC6FunctionNames[envelope.bvlcFunction]
	}
	return bacnetBVLCFunctionNames[envelope.bvlcFunction]
}

// decodeBACnetEnvelope accepts a message whose fields come from the envelope
// alone: a BVLL message without an NPDU, since the BACnetIP rule reads an
// NPDU after every BVLC header, and any BACnet/IPv6 message, whose BVLC
// type the rule refuses.
func (a *binParser) decodeBACnetEnvelope(e *ProtocolEvent, wire []byte, fields map[string]any) bool {
	e.semanticSession = cloneSession(e.Session)
	fields["BVLC Type"], fields["BVLC Function"], fields["BVLC Length"], fields["Complete BVLC PDU"] = wire[0], wire[1], uint16(len(wire)), bytes.Clone(wire)
	e.retainRuleEnvelope(map[string]any{"fields": fields, "metadata": nil})
	a.messages.Add(1)
	a.messageBytes.Add(uint64(len(wire)))
	if a.config.Deferred {
		e.Structured = nil
		a.deferred.Add(1)
		return true
	}
	e.Structured, _ = e.Decode()
	e.Status = "decoded"
	a.decoded.Add(1)
	return true
}
