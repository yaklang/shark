package pcaputil

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sync"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark/bin-parser/parser/stream_parser"
)

// The 802.3 length, not the capture's padding or a previous advertisement,
// bounds the BPDU. Only a complete canonical SAP pair/UI or Cisco SNAP PID
// selects STP. An Ethernet multicast destination alone is not identity proof.
func stpEthernetCarrier(eth *layers.Ethernet) (wire []byte, pvst, selected bool, err error) {
	if len(eth.Contents) < 14 {
		return
	}
	n := int(binary.BigEndian.Uint16(eth.Contents[12:14]))
	p := eth.Payload
	for depth := 0; n == 0x8100 || n == 0x88a8; depth++ {
		if depth >= 4 || len(p) < 4 {
			return
		}
		n, p = int(binary.BigEndian.Uint16(p[2:4])), p[4:]
	}
	if n > 1500 || len(p) < 3 {
		return
	}
	offset := 0
	if p[0] == 0x42 && p[1] == 0x42 && p[2] == 3 {
		offset = 3
	} else if len(p) >= 8 && p[0] == 0xaa && p[1] == 0xaa && p[2] == 3 && p[3] == 0 && p[4] == 0 && p[5] == 12 && p[6] == 1 && p[7] == 11 {
		offset, pvst = 8, true
	} else {
		return
	}
	selected = true
	if n < offset {
		return nil, pvst, true, protocolError(ErrMalformedMessage, "STP carrier length excludes its LLC/SNAP header")
	}
	if n > len(p) {
		return p[offset:], pvst, true, protocolError(ErrNeedMore, "STP declared 802.3 carrier is not fully captured")
	}
	return p[offset:n], pvst, true, nil
}

// Bridges periodically repeat identical advertisements. Keep only the last
// two distinct fixed-layout BPDUs, with no carrier, timing or topology state.
type stpCache struct {
	mu     sync.Mutex
	recent [2]struct {
		wire   []byte
		fields map[string]any
	}
}

func (c *stpCache) fixed(w []byte) (map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, entry := range c.recent {
		if bytes.Equal(entry.wire, w) {
			return entry.fields, nil
		}
	}
	fields, err := stream_parser.DecodeSTPWire(w, false, 1)
	if err == nil {
		c.recent[1] = c.recent[0]
		c.recent[0].wire, c.recent[0].fields = bytes.Clone(w), fields
	}
	return fields, observedWireError(err)
}

func (a *binParser) observeSTP(p gopacket.Packet, evidence captureEvidence) bool {
	// Inspect the literal root Ethernet carrier even when a fast decoder
	// stopped at a VLAN length-form header without adding an LLC layer.
	// Do not promote an inner Ethernet view before its outer IP was validated.
	for _, layer := range p.Layers() {
		if _, ok := layer.(gopacket.NetworkLayer); ok {
			return false
		}
		eth, ok := layer.(*layers.Ethernet)
		if !ok {
			continue
		}
		w, pvst, selected, err := stpEthernetCarrier(eth)
		if !selected {
			return false // do not search past an unsupported root for inner Ethernet signatures
		}
		ci := p.Metadata().CaptureInfo
		e := &ProtocolEvent{Protocol: "stp", Transport: "ethernet", Domain: evidence.Ref.Domain,
			Timestamp: ci.Timestamp, Source: eth.SrcMAC.String(), Destination: eth.DstMAC.String(),
			Rule: "stp", Entry: "STPFields", Profile: "stp-bounded-bpdu-advertisement", Admission: "observed-802.3-LLC-carrier",
			Completeness: "message", SourceBytes: networkObservationSource(evidence), nativeSessionMessage: true}
		if pvst {
			e.Entry = "PVSTFields"
			e.Admission = "observed-802.3-Cisco-SNAP-carrier"
		}
		if err == nil && ci.CaptureLength < ci.Length {
			err = protocolError(ErrNeedMore, "STP capture is truncated; complete carrier is not proved")
		}
		wireLength := len(w)
		if len(w) > min(a.budget.MaxFrameBytes, a.config.MaxMessageBytes) {
			err = protocolError(ErrResourceExceeded, "STP BPDU exceeds parser byte budget")
			w = nil
		}
		// A borrowed view exposes no standalone Session or summary. Preserve
		// carrier and budget checks, but build the tree only if Fields is read.
		fixed := err == nil && !pvst && a.budget.MaxCollectionElements > 0 && stream_parser.IsFixedSTPWire(w)
		if fixed && a.view && a.config.Deferred {
			e.viewFixedSTP = true
			a.finishProtocolDatagram(e, w, nil, nil)
			a.emit(e)
			return true
		}
		var fields map[string]any
		if fixed {
			fields, err = a.stp.fixed(w)
			e.Session = cloneSession(fields)
			e.semanticFields = fields
		} else if err == nil {
			fields, err = stream_parser.DecodeSTPWire(w, pvst, a.budget.MaxCollectionElements)
			err = observedWireError(err)
			e.Session = fields
			e.semanticFields = cloneSession(fields)
		}
		e.semanticSession = e.semanticFields
		a.finishProtocolDatagram(e, w, nil, err)
		if wireLength > 0 && len(e.Raw) == 0 && e.Status == "limited" {
			e.Length = wireLength
			a.messageBytes.Add(uint64(wireLength))
			a.limited.Add(uint64(wireLength))
		}
		if err != nil {
			// A rejected body did not produce an exhaustive field tree. A
			// negative field predicate cannot turn that refusal into absence.
			e.Completeness = "limited"
		} else {
			if fields["Unselected Extensions"] == true {
				e.Completeness = "limited"
			}
			e.Admission += "-and-complete-BPDU-grammar"
			e.Summary = fmt.Sprintf("%s %s", fields["Protocol Name"], fields["Packet Name"])
			if fields["Conformance Warning"] != nil {
				e.Summary += fmt.Sprintf(" · wire version=%v · compatibility layout", fields["Version"])
			}
			if root, ok := fields["Root MAC"]; ok {
				e.Summary += fmt.Sprintf(" · advertised root %v/%v/%v · cost=%v port=0x%04x", fields["Root Priority"], fields["Root System ID Extension"], root, fields["Root Path Cost"], routingNumber(fields, "Port ID"))
			}
		}
		a.emit(e)
		return true
	}
	return false
}
