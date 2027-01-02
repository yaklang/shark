package pcaputil

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	enipCommandListIdentity = 0x0063
	enipCPFCIPIdentity      = 0x000c
	enipPort                = 44818
	enipListIdentityProfile = "ethernet-ip-list-identity"
)

// enipListIdentityRequest is the 24-byte header-only request a scanner sends
// to TCP or UDP 44818. It carries no other evidence, so callers also require
// the port.
func enipListIdentityRequest(w []byte) bool {
	h, ok := parseENIPHeader(w)
	return ok && len(w) == enipHeaderSize && h.command == enipCommandListIdentity && h.length == 0 && h.session == 0 && h.status == 0 && h.options == 0
}

func enipHeaderFields(h enipHeader) map[string]any {
	return map[string]any{
		"Command Code":   h.command,
		"Command":        enipCommandName(h.command),
		"Length":         h.length,
		"Session Handle": h.session,
		"Status":         h.status,
		"Sender Context": bytes.Clone(h.context[:]),
		"Options":        h.options,
		"Encapsulation":  "EtherNet/IP",
	}
}

// projectENIPListIdentity reads the CPF item list of a ListIdentity response
// and projects the first CIP Identity item (CIP Vol 2, 2-4.2.3).
func projectENIPListIdentity(fields map[string]any, body []byte) error {
	bad := func(why string) error {
		return protocolError(ErrMalformedMessage, "EtherNet/IP ListIdentity %s", why)
	}
	if len(body) < 2 {
		return bad("item count is truncated")
	}
	count, items := int(binary.LittleEndian.Uint16(body)), body[2:]
	fields["Item Count"] = uint16(count)
	found := false
	for i := 0; i < count; i++ {
		if len(items) < 4 {
			return bad("item header is truncated")
		}
		typ, n := binary.LittleEndian.Uint16(items), int(binary.LittleEndian.Uint16(items[2:]))
		if n > len(items)-4 {
			return bad("item length exceeds the message")
		}
		if typ == enipCPFCIPIdentity && !found {
			if err := enipIdentityItem(fields, items[4:4+n]); err != nil {
				return err
			}
			found = true
		}
		items = items[4+n:]
	}
	if len(items) != 0 {
		return bad("has trailing bytes")
	}
	if !found {
		return protocolError(ErrUnsupportedFeature, "EtherNet/IP ListIdentity response has no CIP Identity item")
	}
	return nil
}

func enipIdentityItem(fields map[string]any, d []byte) error {
	if len(d) < 34 || int(d[32]) > len(d)-34 {
		return protocolError(ErrMalformedMessage, "EtherNet/IP CIP Identity item is truncated")
	}
	name := int(d[32])
	fields["Encapsulation Version"] = binary.LittleEndian.Uint16(d)
	fields["Socket Address"] = netip.AddrFrom4([4]byte(d[6:10])).String()
	fields["Socket Port"] = binary.BigEndian.Uint16(d[4:])
	fields["Vendor ID"] = binary.LittleEndian.Uint16(d[18:])
	fields["Device Type"] = binary.LittleEndian.Uint16(d[20:])
	fields["Product Code"] = binary.LittleEndian.Uint16(d[22:])
	fields["Revision"] = fmt.Sprintf("%d.%02d", d[24], d[25])
	fields["Device Status"] = binary.LittleEndian.Uint16(d[26:])
	fields["Serial Number"] = binary.LittleEndian.Uint32(d[28:])
	fields["Product Name"] = string(d[33 : 33+name])
	fields["State"] = d[33+name]
	return nil
}

// consumeListIdentity handles ListIdentity on an EtherNet/IP TCP connection.
// It needs no registered session and leaves CIP request state untouched.
func (p *binENIP) consumeListIdentity(dir int, h enipHeader, body []byte, fields map[string]any) (map[string]any, error) {
	if dir == p.clientDir {
		if h.length != 0 || h.status != 0 {
			return nil, protocolError(ErrMalformedMessage, "EtherNet/IP ListIdentity request must be header-only with zero status")
		}
		fields["Role"] = "ListIdentity Request"
		p.listIdentityID, p.transactionID = p.eventID, p.eventID
		return fields, nil
	}
	if h.status != 0 {
		return nil, protocolError(ErrUnsupportedFeature, "EtherNet/IP ListIdentity error0x%08x is outside selected success profile", h.status)
	}
	if err := projectENIPListIdentity(fields, body); err != nil {
		return nil, err
	}
	fields["Role"] = "ListIdentity Response"
	if p.listIdentityID != 0 {
		p.responseTo, p.transactionID, p.listIdentityID = p.listIdentityID, p.listIdentityID, 0
	}
	return fields, nil
}

// decodeENIPDatagram admits UDP ListIdentity on port 44818: the broadcast
// discovery request and each device's unicast answer.
func (a *binParser) decodeENIPDatagram(e *ProtocolEvent, w []byte, src, dst uint16) bool {
	if src != enipPort && dst != enipPort {
		return false
	}
	h, ok := parseENIPHeader(w)
	if !ok || h.command != enipCommandListIdentity || h.options != 0 || h.status != 0 || enipHeaderSize+int(h.length) != len(w) {
		return false
	}
	fields := enipHeaderFields(h)
	var err error
	if h.length == 0 {
		fields["Role"] = "ListIdentity Request"
	} else {
		fields["Role"] = "ListIdentity Response"
		err = projectENIPListIdentity(fields, w[enipHeaderSize:])
	}
	e.Protocol, e.Profile, e.Admission, e.Completeness = "enip", enipListIdentityProfile, "wire-and-port-hint", "message"
	e.nativeENIPObservation = true
	if e.ID == 0 {
		e.ID = a.ids.Add(1)
	}
	if err == nil {
		e.semanticFields = cloneSession(fields)
		e.Session = fields
		e.semanticSession = cloneSession(fields)
	}
	a.finishProtocolDatagram(e, w, nil, err)
	return true
}
