package pcaputil

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

const bacnetIPv4UDPPort = 47808

// bacnetPort reports the sixteen UDP ports 0xBAC0-0xBACF that BACnet/IP
// networks sharing one IP network are assigned from (ASHRAE 135 Annex J.1.2).
func bacnetPort(port uint16) bool { return port&0xfff0 == bacnetIPv4UDPPort }

type bacnetIPEnvelope struct {
	bvlcType     uint8
	bvlcFunction uint8
	npduControl  uint8
	apduOffset   int
	apduType     uint8
	service      uint8
	serviceName  string

	// Routing observations, present when NPDU control bits 5 (destination)
	// and 3 (source) are set. MACs alias the inspected wire.
	dnet, snet uint16
	dadr, sadr []byte
	hopCount   uint8

	// Network-layer message (NPDU control bit 7) in place of an APDU.
	messageType uint8
	nsdu        []byte
	networks    []uint16

	// B/IP or B/IPv6 address and port of a forwarded message's original
	// source, and the body of a BVLL message that carries no NPDU. Both
	// alias the wire.
	origin, bvll []byte

	// BACnet/IPv6 virtual MAC addresses (Annex U.5) of the BVLL header.
	// Each is three bytes of the wire, or nil when the function has none.
	sourceVMAC, destinationVMAC, targetVMAC []byte
}

// Longest data-link MAC a BACnet network carries: LonTalk's 7 bytes, before
// Ethernet/BACnet-IP/SC at 6, IPv6 VMAC at 3 and MS/TP or ARCNET at 1.
const bacnetMaxMACLength = 7

// inspectBACnetIP recognizes a BACnet/IP (ASHRAE 135 Annex J) or
// BACnet/IPv6 (Annex U) BVLL message by complete BVLC, NPDU, and APDU checks.
// Functions without an NPDU must have the exact body their function defines.
// maxElements bounds the table entries and network numbers one message lists.
func inspectBACnetIP(wire []byte, maxElements int) (bacnetIPEnvelope, bool) {
	var out bacnetIPEnvelope
	if len(wire) < 4 || int(binary.BigEndian.Uint16(wire[2:4])) != len(wire) {
		return out, false
	}
	out.bvlcType, out.bvlcFunction = wire[0], wire[1]
	npdu, ok := 0, false
	switch wire[0] {
	case 0x81:
		npdu, ok = out.readBVLC(wire, maxElements)
	case 0x82:
		npdu, ok = out.readBVLC6(wire)
	}
	if !ok || out.bvll != nil {
		return out, ok
	}
	return out, out.readNPDU(wire, npdu, maxElements)
}

// admitBACnet names the evidence that admits a datagram, or returns "".
// Without an APDU to check, a message is a few constrained bytes that RTP and
// other traffic repeat, so it needs a BACnet port or an explicit selection.
func (a *binParser) admitBACnet(wire []byte, src, dst uint16) (bacnetIPEnvelope, string) {
	envelope, ok := inspectBACnetIP(wire, a.budget.MaxCollectionElements)
	switch {
	case !ok:
		return envelope, ""
	case a.protocolDatagramSelection(src, dst) == "bacnet":
		return envelope, "explicit-decode-as"
	case bacnetPort(src) || bacnetPort(dst):
		return envelope, "wire-and-port-hint"
	case envelope.apduOffset != 0:
		return envelope, "wire-signature"
	}
	return envelope, ""
}

// readBVLC reads the Annex J header and returns the offset of the NPDU.
func (out *bacnetIPEnvelope) readBVLC(wire []byte, maxElements int) (int, bool) {
	switch wire[1] {
	case 0x04: // Forwarded-NPDU: original source B/IP address, then the NPDU.
		if len(wire) < 10 {
			return 0, false
		}
		out.origin = wire[4:10]
		return 10, true
	case 0x09, 0x0a, 0x0b:
		return 4, true
	}
	out.bvll = wire[4:]
	return 0, out.readBVLL(maxElements)
}

func (out *bacnetIPEnvelope) readNPDU(wire []byte, npdu, maxElements int) bool {
	if len(wire) < npdu+3 || wire[npdu] != 0x01 {
		return false
	}
	control := wire[npdu+1]
	// Bits 7/5/3 select a network message and the destination and source
	// routing addresses; the APDU or NSDU starts after them, never at a
	// fixed offset, so routing bytes cannot be read as service data.
	// Reserved bits 6/4 must be zero. Bits 1/0 are network priority and
	// bit 2 is expecting-reply; neither extends the header.
	if control&0x50 != 0 {
		return false
	}
	out.npduControl = control
	at, ok := out.readRoutes(wire[npdu:])
	at += npdu
	if !ok || at >= len(wire) {
		return false
	}
	if control&0x80 != 0 {
		return out.readNetworkMessage(wire[at:], maxElements)
	}

	apdu := wire[at:]
	pduType := apdu[0] >> 4
	segmented := apdu[0]&0x08 != 0
	if !segmented && apdu[0]&0x04 != 0 {
		return false
	}
	serviceOffset := -1
	switch pduType {
	case 0x0: // Confirmed-Request.
		if apdu[0]&0x01 != 0 {
			return false
		}
		serviceOffset = 3
		if segmented {
			serviceOffset = 5
		}
	case 0x1: // Unconfirmed-Request.
		if apdu[0]&0x0f != 0 {
			return false
		}
		serviceOffset = 1
	case 0x2: // SimpleACK.
		if apdu[0]&0x0f != 0 {
			return false
		}
		serviceOffset = 2
	case 0x3: // ComplexACK.
		if apdu[0]&0x03 != 0 {
			return false
		}
		serviceOffset = 2
		if segmented {
			serviceOffset = 4
		}
	default:
		// SegmentACK, Error, Reject, Abort, and reserved PDU types are outside
		// this M0 service-selection profile.
		return false
	}
	if len(apdu) <= serviceOffset {
		return false
	}

	out.apduOffset, out.apduType, out.service = at, pduType, apdu[serviceOffset]
	out.serviceName = bacnetIPServiceName(pduType, out.service)
	return true
}

func bacnetIPServiceName(pduType, service uint8) string {
	switch pduType {
	case 0x1: // Unconfirmed service choices.
		switch service {
		case 0:
			return "I-Am"
		case 8:
			return "Who-Is"
		}
	case 0x0, 0x2, 0x3: // Confirmed service choices and their responses.
		switch service {
		case 12:
			return "ReadProperty"
		case 15:
			return "WriteProperty"
		}
	}
	return ""
}

func (a *binParser) decodeBACnetDatagram(e *ProtocolEvent, wire []byte, src, dst uint16) bool {
	envelope, admission := a.admitBACnet(wire, src, dst)
	if admission == "" {
		return false
	}
	spec := a.specs["application-layer.extended_protocols/BACnetIP"]
	if spec == nil {
		return false
	}

	e.Protocol = "bacnet"
	e.Profile = "bacnet-ip-envelope"
	e.Admission = admission
	e.Rule, e.Entry, e.plan = spec.rule, spec.entry, spec.plan
	e.Raw = bytes.Clone(wire)
	e.Length = len(wire)
	e.Completeness = "message"
	e.Summary = envelope.label()
	e.Status = "deferred"
	e.Session = map[string]any{"BVLC Type": envelope.bvlcType, "BVLC Function": envelope.bvlcFunction}
	projectBACnetBVLL(e.Session, envelope)
	if envelope.bvll != nil {
		e.Summary += " " + envelope.functionName()
		return a.decodeBACnetEnvelope(e, wire, cloneSession(e.Session))
	}
	network := envelope.npduControl&0x80 != 0
	e.Session["NPDU Control"] = envelope.npduControl
	if !network {
		e.Session["APDU Type"] = bacnetPDUTypeName(envelope.apduType)
		e.Session["Service Choice"] = envelope.service
		e.Session["APDU"] = bytes.Clone(wire[envelope.apduOffset:])
	}
	if envelope.serviceName != "" {
		e.Session["Service"] = envelope.serviceName
		e.Summary = fmt.Sprintf("%s %s", envelope.label(), envelope.serviceName)
	}
	projectBACnetNPDU(e.Session, envelope)
	if name, ok := e.Session["Network Message"].(string); ok {
		e.Summary = fmt.Sprintf("%s %s", envelope.label(), name)
	}
	if !network {
		projectBACnetDevice(e.Session, envelope, wire[envelope.apduOffset:])
	}

	if envelope.bvlcType == 0x82 {
		fields := map[string]any{}
		projectBACnetEnvelope(fields, envelope, wire)
		return a.decodeBACnetEnvelope(e, wire, fields)
	}

	// Accepted observations own query context independently of public projections.
	e.semanticSession = cloneSession(e.Session)
	a.messages.Add(1)
	a.messageBytes.Add(uint64(len(wire)))
	result, err := e.Decode()
	if err != nil {
		e.Status, e.Completeness = "malformed", "malformed"
		e.ExpertCode, e.Error = "BACnetDecodeFailed", err.Error()
		a.malformed.Add(1)
		return true
	}
	if fields := protocolFields(result); fields != nil {
		projectBACnetEnvelope(fields, envelope, wire)
		// These envelope observations are part of the decoded field contract.
		// A deferred retry of the YAML rule alone cannot reconstruct them.
		e.retainRuleEnvelope(result)
	}
	if a.config.Deferred {
		e.Structured = nil
		a.deferred.Add(1)
	} else {
		e.Structured = result
		e.Status = "decoded"
		a.decoded.Add(1)
	}
	return true
}

// projectBACnetEnvelope adds the NPDU and APDU observations of an NPDU
// message to its decoded fields. The BACnetIP rule reads everything after a
// two-byte NPDU at a fixed offset as APDU; routing bytes, network-layer
// messages and the NPDU of a forwarded message are not, so the envelope
// decides.
func projectBACnetEnvelope(fields map[string]any, envelope bacnetIPEnvelope, wire []byte) {
	if envelope.npduControl&0x80 != 0 {
		delete(fields, "APDU")
	} else {
		fields["APDU"] = bytes.Clone(wire[envelope.apduOffset:])
		fields["APDU Type"] = bacnetPDUTypeName(envelope.apduType)
		fields["Service Choice"] = envelope.service
	}
	if envelope.serviceName != "" {
		fields["Service"] = envelope.serviceName
	}
	projectBACnetNPDU(fields, envelope)
	projectBACnetBVLL(fields, envelope)
	fields["NPDU Version"], fields["NPDU Control"] = uint8(1), envelope.npduControl
	fields["Complete BVLC PDU"] = bytes.Clone(wire)
}

func bacnetPDUTypeName(pduType uint8) string {
	switch pduType {
	case 0x0:
		return "Confirmed-Request"
	case 0x1:
		return "Unconfirmed-Request"
	case 0x2:
		return "SimpleACK"
	case 0x3:
		return "ComplexACK"
	default:
		return fmt.Sprintf("PDU-%d", pduType)
	}
}
