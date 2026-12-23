package pcaputil

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// binModbus is the transaction state for Modbus TCP.
// Port 502 is never consulted. RTU/ASCII and TLS Modbus are out of scope.
type binModbus struct {
	pending    map[uint16]modbusRequest
	client     int
	hasClient  bool
	maxPending int
}

type modbusRequest struct {
	direction      int
	unit, function byte
	name           string
	prefix         [6]byte // longest fixed echo is FC 22
}

func probeModbus(w []byte, limit int) ProbeResult {
	if len(w) < 8 {
		if len(w) >= 4 && binary.BigEndian.Uint16(w[2:4]) == 0 {
			return probeNeed("modbus", "tcp", len(w), 8)
		}
		return ProbeResult{Verdict: ProbeReject}
	}
	if binary.BigEndian.Uint16(w[2:4]) != 0 {
		return ProbeResult{Verdict: ProbeReject}
	}
	// RFC 9000 long headers put Version in bytes 1–4. Transaction ID 0x8001
	// is 0x80 0x01 and is still a valid MBAP TID.
	if len(w) >= 5 && w[0]&0xc0 == 0xc0 {
		switch binary.BigEndian.Uint32(w[1:5]) {
		case 0, 1:
			return ProbeResult{Verdict: ProbeReject}
		}
	}
	n := int(binary.BigEndian.Uint16(w[4:6]))
	if n < 2 || n > 254 {
		return ProbeResult{Verdict: ProbeReject}
	}
	fc := w[7] & 0x7f
	if fc == 0 {
		return ProbeResult{Verdict: ProbeReject}
	}
	// MBAP alone also matches unrelated binary envelopes such as DICOM.
	// Validate the supported PDU shape using only its bounded header; total
	// stream length may include subsequent frames or just a partial first frame.
	need := 12
	if w[7]&0x80 != 0 {
		if n != 3 {
			return ProbeResult{Verdict: ProbeReject}
		}
		need = 9
	} else if fc == 43 {
		if n < 5 {
			return ProbeResult{Verdict: ProbeReject}
		}
		need = 11
	} else if fc <= 4 && n != 6 {
		if n < 4 {
			return ProbeResult{Verdict: ProbeReject}
		}
		need = 9
	} else if (fc == 5 || fc == 6) && n != 6 {
		return ProbeResult{Verdict: ProbeReject}
	} else if fc == 15 || fc == 16 {
		if n != 6 {
			if n < 7 {
				return ProbeResult{Verdict: ProbeReject}
			}
			need = 13
		}
	} else if fc > 6 {
		// A function-only request ends at byte eight. For larger frames
		// inspect up to the preview budget and let MBAP bound the rest.
		need = min(n+6, limit)
	}
	if len(w) < need {
		return probeNeed("modbus", "tcp", len(w), min(limit, need))
	}
	if fc == 43 && w[7]&0x80 == 0 && (w[8] != modbusMEIDeviceID || w[9] < 1 || w[9] > 4) {
		return ProbeResult{Verdict: ProbeReject}
	}
	if w[7]&0x80 == 0 && fc != 43 {
		if fc <= 4 && n != 6 {
			if int(w[8]) != n-3 || w[8] == 0 || fc >= 3 && w[8]%2 != 0 {
				return ProbeResult{Verdict: ProbeReject}
			}
		} else if (fc == 15 || fc == 16) && n != 6 {
			quantity := int(binary.BigEndian.Uint16(w[10:12]))
			expected, maximum := (quantity+7)/8, 1968
			if fc == 16 {
				expected, maximum = quantity*2, 123
			}
			if quantity == 0 || quantity > maximum || int(w[12]) != expected || n != 7+expected {
				return ProbeResult{Verdict: ProbeReject}
			}
		}
	}
	if len(w) >= n+6 {
		pdu := w[7 : n+6]
		if parseModbusPDU(nil, pdu, false) != nil && parseModbusPDU(nil, pdu, true) != nil {
			return ProbeResult{Verdict: ProbeReject}
		}
	}
	return probeAccept("modbus", "tcp", 91)
}

func (f *binFlow) frameModbus(w []byte) (int, *binSpec, error) {
	s := f.modbus
	if s == nil {
		return 0, nil, sessionContext("Modbus session was not observed")
	}
	if err := f.reserveSession(256 + int64(len(s.pending)+1)*96); err != nil {
		return 0, nil, err
	}
	if len(w) < 6 {
		return 0, nil, nil
	}
	if binary.BigEndian.Uint16(w[2:4]) != 0 {
		return 0, nil, fmt.Errorf("modbus: protocol id must be zero")
	}
	n := 6 + int(binary.BigEndian.Uint16(w[4:6]))
	if n < 8 || n > 260 {
		return 0, nil, fmt.Errorf("modbus: MBAP length out of range")
	}
	if n > f.a.config.MaxMessageBytes {
		return f.a.config.MaxMessageBytes + 1, nil, nil
	}
	if n > len(w) {
		return n, nil, nil
	}
	return n, f.spec("extended_protocols", "ModbusTCP"), nil
}

func modbusFCName(fc byte) string {
	switch fc {
	case 1:
		return "Read Coils"
	case 2:
		return "Read Discrete Inputs"
	case 3:
		return "Read Holding Registers"
	case 4:
		return "Read Input Registers"
	case 5:
		return "Write Single Coil"
	case 6:
		return "Write Single Register"
	case 7:
		return "Read Exception Status"
	case 8:
		return "Diagnostics"
	case 11:
		return "Get Comm Event Counter"
	case 12:
		return "Get Comm Event Log"
	case 15:
		return "Write Multiple Coils"
	case 16:
		return "Write Multiple Registers"
	case 17:
		return "Report Server ID"
	case 20:
		return "Read File Record"
	case 21:
		return "Write File Record"
	case 22:
		return "Mask Write Register"
	case 23:
		return "Read/Write Multiple Registers"
	case 24:
		return "Read FIFO Queue"
	case 43:
		return "Read Device Identification"
	default:
		return fmt.Sprintf("FC %d", fc)
	}
}

func (s *binModbus) consume(dir int, raw []byte) (map[string]any, error) {
	if len(raw) < 8 {
		return nil, fmt.Errorf("modbus: truncated MBAP")
	}
	if binary.BigEndian.Uint16(raw[2:4]) != 0 {
		return nil, fmt.Errorf("modbus: protocol id must be zero")
	}
	n := 6 + int(binary.BigEndian.Uint16(raw[4:6]))
	if n != len(raw) {
		return nil, fmt.Errorf("modbus: length does not match frame")
	}
	tid := binary.BigEndian.Uint16(raw[0:2])
	unit, fc := raw[6], raw[7]
	exc := fc&0x80 != 0
	base := fc & 0x7f
	name := modbusFCName(base)
	out := map[string]any{
		"Packet Name": name, "Transaction ID": int(tid), "Unit ID": int(unit),
		"Function Code": int(fc),
	}
	if s.pending == nil {
		s.pending = map[uint16]modbusRequest{}
	}
	req, matched := s.pending[tid]
	if exc && s.hasClient && dir == s.client {
		return nil, fmt.Errorf("modbus: exception received from request direction")
	}
	response := exc || s.hasClient && dir != s.client || matched && req.direction != dir
	if response && matched && (req.unit != unit || req.function != base) {
		return nil, fmt.Errorf("modbus: response unit/function differs from request")
	}
	if err := parseModbusPDU(out, raw[7:], response); err != nil {
		return nil, err
	}
	if response && matched && !exc {
		if err := req.checkReply(raw[8:]); err != nil {
			return nil, err
		}
	}
	if exc {
		if !s.hasClient {
			s.client, s.hasClient = 1-dir, true
		}
		out["Exception"] = true
		out["Packet Name"] = name + " Exception"
		out["Exception Code"] = int(raw[8])
	}
	if response {
		out["Role"] = "response"
		if matched {
			out["In Reply To"] = req.name
			delete(s.pending, tid)
		} else {
			out["Association"] = "missing-request"
		}
	} else {
		s.client, s.hasClient = dir, true
		if !matched && len(s.pending) >= sessionCollectionLimit(s.maxPending) {
			return nil, protocolError(ErrResourceExceeded, "Modbus pending transaction budget exceeded")
		}
		req := modbusRequest{direction: dir, unit: unit, function: base, name: name}
		copy(req.prefix[:], raw[8:])
		s.pending[tid] = req
		out["Role"] = "request"
	}
	return out, nil
}

func (req modbusRequest) checkReply(body []byte) error {
	switch req.function {
	case 1, 2, 3, 4, 23:
		quantity := int(binary.BigEndian.Uint16(req.prefix[2:]))
		expected := (quantity + 7) / 8
		if req.function >= 3 {
			expected = quantity * 2
		}
		if int(body[0]) != expected {
			return fmt.Errorf("modbus: response byte count differs from requested quantity")
		}
	case 5, 6, 15, 16, 22:
		if !bytes.Equal(body, req.prefix[:len(body)]) {
			return fmt.Errorf("modbus: response address or quantity/value differs from request")
		}
	case 8:
		if !bytes.Equal(body[:2], req.prefix[:2]) {
			return fmt.Errorf("modbus: response diagnostic code differs from request")
		}
	case 43:
		if !bytes.Equal(body[:2], req.prefix[:2]) {
			return fmt.Errorf("modbus: response MEI type or read device ID code differs from request")
		}
	}
	return nil
}

// A nil destination checks the wire shape during protocol detection.
func parseModbusPDU(out map[string]any, pdu []byte, response bool) error {
	if len(pdu) == 0 || len(pdu) > 253 {
		return fmt.Errorf("modbus: invalid PDU length")
	}
	fc, body := pdu[0], pdu[1:]
	if fc&0x80 != 0 {
		if len(body) != 1 {
			return fmt.Errorf("modbus: invalid exception length")
		}
		return nil
	}
	switch fc {
	case 1, 2, 3, 4, 5, 6, 15, 16:
		if err := validateModbusData(fc, body, response); err != nil {
			return err
		}
		if out != nil {
			projectModbusData(out, fc, body, response)
		}
	case 7, 8, 11, 12, 17:
		return modbusDiagnostics(out, fc, body, response)
	case 22, 23, 24:
		return modbusRegisterAccess(out, fc, body, response)
	case 43:
		return modbusDeviceID(out, body, response)
	default:
		// MBAP still delimits the PDU. Function Data remains available in Fields.
		if out != nil {
			out["Semantic Status"] = "unsupported-function"
		}
	}
	return nil
}

func validateModbusData(fc byte, body []byte, response bool) error {
	if response && fc <= 4 {
		if len(body) == 0 || int(body[0]) != len(body)-1 || body[0] == 0 || fc >= 3 && body[0]%2 != 0 {
			return fmt.Errorf("modbus: invalid response byte count")
		}
		return nil
	}
	if fc <= 6 || response {
		if len(body) != 4 {
			return fmt.Errorf("modbus: expected address and quantity/value")
		}
	} else {
		if len(body) < 5 || int(body[4]) != len(body)-5 {
			return fmt.Errorf("modbus: invalid write byte count")
		}
	}
	if !response && fc != 5 && fc != 6 {
		quantity := int(binary.BigEndian.Uint16(body[2:4]))
		limit := 2000
		if fc == 3 || fc == 4 {
			limit = 125
		}
		if fc == 15 {
			limit = 1968
		}
		if fc == 16 {
			limit = 123
		}
		if quantity == 0 || quantity > limit {
			return fmt.Errorf("modbus: invalid quantity")
		}
		if fc == 15 && int(body[4]) != (quantity+7)/8 || fc == 16 && int(body[4]) != quantity*2 {
			return fmt.Errorf("modbus: quantity/byte count mismatch")
		}
	}
	if fc == 5 && binary.BigEndian.Uint16(body[2:4]) != 0 && binary.BigEndian.Uint16(body[2:4]) != 0xff00 {
		return fmt.Errorf("modbus: invalid coil value")
	}
	return nil
}

// projectModbusData exposes the validated data fields of a non-exception PDU.
// Reads answer with a byte count and data, writes echo address and value or
// quantity. Register contents are listed; coil bitmaps stay in Function Data.
func projectModbusData(out map[string]any, fc byte, body []byte, response bool) {
	if response && fc <= 4 {
		out["Byte Count"] = int(body[0])
		if fc >= 3 {
			out["Register Values"] = modbusRegisters(body[1:])
		}
		return
	}
	out["Address"] = int(binary.BigEndian.Uint16(body))
	if fc == 5 || fc == 6 {
		out["Value"] = int(binary.BigEndian.Uint16(body[2:]))
		return
	}
	out["Quantity"] = int(binary.BigEndian.Uint16(body[2:]))
	if !response && (fc == 15 || fc == 16) {
		out["Byte Count"] = int(body[4])
		if fc == 16 {
			out["Register Values"] = modbusRegisters(body[5:])
		}
	}
}

func modbusRegisters(b []byte) []int {
	values := make([]int, len(b)/2)
	for i := range values {
		values[i] = int(binary.BigEndian.Uint16(b[2*i:]))
	}
	return values
}
