package pcaputil

import "encoding/binary"

// BVLL function names of ASHRAE 135 Annex U.2, indexed by function code.
var bacnetBVLC6FunctionNames = [...]string{
	"BVLC-Result",
	"Original-Unicast-NPDU",
	"Original-Broadcast-NPDU",
	"Address-Resolution",
	"Forwarded-Address-Resolution",
	"Address-Resolution-ACK",
	"Virtual-Address-Resolution",
	"Virtual-Address-Resolution-ACK",
	"Forwarded-NPDU",
	"Register-Foreign-Device",
	"Delete-Foreign-Device-Table-Entry",
	"Secure-BVLL",
	"Distribute-Broadcast-To-Network",
}

// BVLC-Result codes (U.2.1.1): success, or the NAK of the function whose
// code is the result code shifted right by four.
var bacnetBVLC6ResultNames = map[uint16]string{
	0x0000: "Successful completion",
	0x0030: "Address-Resolution NAK",
	0x0060: "Virtual-Address-Resolution NAK",
	0x0090: "Register-Foreign-Device NAK",
	0x00a0: "Delete-Foreign-Device-Table-Entry NAK",
	0x00c0: "Distribute-Broadcast-To-Network NAK",
}

// Exact body after the source virtual address of the functions that carry
// no NPDU: result code, target or destination VMAC, a forwarded target VMAC
// and original B/IPv6 address, nothing, time-to-live, or an FDT entry.
var bacnetBVLC6BodyLength = map[uint8]int{0x00: 2, 0x03: 3, 0x04: 21, 0x05: 3, 0x06: 0, 0x07: 3, 0x09: 2, 0x0a: 18}

// readBVLC6 reads the Annex U header and returns the offset of the NPDU.
// Every function but Secure-BVLL starts with the source virtual address;
// for forwarded messages it is the original source's.
func (out *bacnetIPEnvelope) readBVLC6(wire []byte) (int, bool) {
	if out.bvlcFunction == 0x0b {
		// Secure-BVLL: an opaque security wrapper (clause 24.3), at least its
		// fifteen-byte header up to the timestamp and a sixteen-byte signature.
		out.bvll = wire[4:]
		return 0, len(out.bvll) >= 31
	}
	if len(wire) < 7 {
		return 0, false
	}
	out.sourceVMAC = wire[4:7]
	switch out.bvlcFunction {
	case 0x02, 0x0c: // Original-Broadcast-NPDU, Distribute-Broadcast-To-Network.
		return 7, true
	case 0x01: // Original-Unicast-NPDU: destination virtual address.
		if len(wire) < 10 {
			return 0, false
		}
		out.destinationVMAC = wire[7:10]
		return 10, true
	case 0x08: // Forwarded-NPDU: original source B/IPv6 address.
		if len(wire) < 25 {
			return 0, false
		}
		out.origin = wire[7:25]
		return 25, true
	}
	n, ok := bacnetBVLC6BodyLength[out.bvlcFunction]
	if !ok || len(wire)-7 != n {
		return 0, false
	}
	out.bvll = wire[7:]
	switch out.bvlcFunction {
	case 0x00:
		_, ok = bacnetBVLC6ResultNames[binary.BigEndian.Uint16(out.bvll)]
	case 0x03:
		out.targetVMAC = out.bvll
	case 0x04:
		out.targetVMAC, out.origin = out.bvll[:3], out.bvll[3:]
	case 0x05, 0x07:
		out.destinationVMAC = out.bvll
	}
	return 0, ok
}

// projectBACnetBVLL6 adds the virtual addresses of a BACnet/IPv6 header and
// the body of a management message.
func projectBACnetBVLL6(out map[string]any, envelope bacnetIPEnvelope) {
	projectBACnetVMAC(out, "Source Virtual Address", envelope.sourceVMAC)
	projectBACnetVMAC(out, "Destination Virtual Address", envelope.destinationVMAC)
	projectBACnetVMAC(out, "Target Virtual Address", envelope.targetVMAC)
	b := envelope.bvll
	switch envelope.bvlcFunction {
	case 0x00:
		code := binary.BigEndian.Uint16(b)
		out["Result Code"], out["Result"] = code, bacnetBVLC6ResultNames[code]
	case 0x09:
		out["Time-To-Live"] = binary.BigEndian.Uint16(b)
	case 0x0a:
		out["FDT Entry Address"], out["FDT Entry Port"] = bacnetBIPAddress(b)
	}
}

// A virtual MAC address is three bytes, reported as the number TShark shows.
func projectBACnetVMAC(out map[string]any, key string, vmac []byte) {
	if vmac != nil {
		out[key] = uint32(vmac[0])<<16 | uint32(vmac[1])<<8 | uint32(vmac[2])
	}
}
