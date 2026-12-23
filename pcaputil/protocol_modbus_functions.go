package pcaputil

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

func modbusDiagnostics(out map[string]any, fc byte, body []byte, response bool) error {
	if !response && fc != 8 {
		if len(body) != 0 {
			return fmt.Errorf("modbus: unexpected data in FC %d request", fc)
		}
		return nil
	}
	switch fc {
	case 7:
		if len(body) != 1 {
			return fmt.Errorf("modbus: invalid exception status length")
		}
		if out != nil {
			out["Exception Status"] = int(body[0])
		}
	case 8:
		if len(body) < 4 || len(body)%2 != 0 {
			return fmt.Errorf("modbus: invalid diagnostics length")
		}
		if out != nil {
			out["Diagnostic Code"] = int(binary.BigEndian.Uint16(body))
			out["Diagnostic Data"] = bytes.Clone(body[2:])
		}
	case 11, 12:
		if fc == 12 {
			if len(body) < 7 || len(body) > 71 || int(body[0]) != len(body)-1 {
				return fmt.Errorf("modbus: invalid event log byte count")
			}
			body = body[1:]
			if out != nil {
				out["Byte Count"] = len(body)
				out["Message Count"] = int(binary.BigEndian.Uint16(body[4:]))
				out["Events"] = bytes.Clone(body[6:])
			}
		} else if len(body) != 4 {
			return fmt.Errorf("modbus: invalid event counter length")
		}
		if out != nil {
			out["Status"] = int(binary.BigEndian.Uint16(body))
			out["Event Count"] = int(binary.BigEndian.Uint16(body[2:]))
		}
	case 17:
		if len(body) < 3 || int(body[0]) != len(body)-1 {
			return fmt.Errorf("modbus: invalid server ID byte count")
		}
		if out != nil {
			// The ID length and optional trailing data are device-specific.
			out["Byte Count"] = int(body[0])
			out["Server ID Data"] = bytes.Clone(body[1:])
		}
	}
	return nil
}

func modbusRegisterAccess(out map[string]any, fc byte, body []byte, response bool) error {
	switch {
	case fc == 22:
		if len(body) != 6 {
			return fmt.Errorf("modbus: invalid mask write length")
		}
		if out != nil {
			out["Address"] = int(binary.BigEndian.Uint16(body))
			out["AND Mask"] = int(binary.BigEndian.Uint16(body[2:]))
			out["OR Mask"] = int(binary.BigEndian.Uint16(body[4:]))
		}
	case fc == 23 && !response:
		if len(body) < 9 {
			return fmt.Errorf("modbus: short read/write request")
		}
		read := int(binary.BigEndian.Uint16(body[2:]))
		write := int(binary.BigEndian.Uint16(body[6:]))
		if read == 0 || read > 125 || write == 0 || write > 121 || int(body[8]) != write*2 || len(body) != 9+write*2 {
			return fmt.Errorf("modbus: invalid read/write quantity or byte count")
		}
		if out != nil {
			out["Read Address"], out["Read Quantity"] = int(binary.BigEndian.Uint16(body)), read
			out["Write Address"], out["Write Quantity"] = int(binary.BigEndian.Uint16(body[4:])), write
			out["Byte Count"] = int(body[8])
			out["Register Values"] = modbusRegisters(body[9:])
		}
	case fc == 23:
		if len(body) < 3 || body[0]%2 != 0 || int(body[0]) != len(body)-1 {
			return fmt.Errorf("modbus: invalid read/write response byte count")
		}
		if out != nil {
			out["Byte Count"] = int(body[0])
			out["Register Values"] = modbusRegisters(body[1:])
		}
	case !response: // FC 24
		if len(body) != 2 {
			return fmt.Errorf("modbus: invalid FIFO pointer length")
		}
		if out != nil {
			out["Address"] = int(binary.BigEndian.Uint16(body))
		}
	default: // FC 24 uses a two-byte count including the queue count itself.
		if len(body) < 4 || int(binary.BigEndian.Uint16(body)) != len(body)-2 {
			return fmt.Errorf("modbus: invalid FIFO byte count")
		}
		count := int(binary.BigEndian.Uint16(body[2:]))
		if count > 31 || len(body) != 4+2*count {
			return fmt.Errorf("modbus: invalid FIFO count")
		}
		if out != nil {
			out["Byte Count"], out["FIFO Count"] = len(body)-2, count
			out["Register Values"] = modbusRegisters(body[4:])
		}
	}
	return nil
}
