package parser

import (
	"encoding/binary"
	"strings"
	"unicode/utf16"

	"github.com/yaklang/shark/internal/ntlm"
)

// ParseNTLMSSPFields exposes the bounded identity fields of an NTLMSSP
// message without attempting to recover secrets or decrypt RPC payloads.
// Offsets are checked against the token before any slice is read.
func ParseNTLMSSPFields(w []byte) (map[string]any, bool) {
	if len(w) < 12 || string(w[:8]) != "NTLMSSP\x00" {
		return nil, false
	}
	messageType := binary.LittleEndian.Uint32(w[8:12])
	fields := map[string]any{"Message Type": messageType}
	switch messageType {
	case 1:
		if len(w) < 32 {
			return nil, false
		}
		flags := binary.LittleEndian.Uint32(w[12:16])
		domain, ok := ntlmMessageString(w, 16, flags, 32)
		if !ok {
			return nil, false
		}
		workstation, ok := ntlmMessageString(w, 24, flags, 32)
		if !ok {
			return nil, false
		}
		fields["Negotiate Flags"] = uint64(flags)
		fields["Domain"] = domain
		fields["Workstation"] = workstation
	case 2:
		if len(w) < 48 {
			return nil, false
		}
		flags := binary.LittleEndian.Uint32(w[20:24])
		header, ok := ntlm.Version(fields, w, flags, 48)
		if !ok {
			return nil, false
		}
		target, ok := ntlmMessageString(w, 12, flags, header)
		if !ok {
			return nil, false
		}
		if flags&0x00800000 != 0 {
			data, ok := ntlmBuffer(w, 40, header)
			if !ok {
				return nil, false
			}
			ntlm.TargetInfo(fields, data)
		}
		fields["Negotiate Flags"] = uint64(flags)
		fields["Target Name"] = target
	case 3:
		if len(w) < 64 {
			return nil, false
		}
		flags := binary.LittleEndian.Uint32(w[60:64])
		header, ok := ntlm.Version(fields, w, flags, 64)
		if !ok {
			return nil, false
		}
		domain, ok := ntlmMessageString(w, 28, flags, header)
		if !ok {
			return nil, false
		}
		user, ok := ntlmMessageString(w, 36, flags, header)
		if !ok {
			return nil, false
		}
		workstation, ok := ntlmMessageString(w, 44, flags, header)
		if !ok {
			return nil, false
		}
		fields["Negotiate Flags"] = uint64(flags)
		fields["Domain"] = domain
		fields["User"] = user
		fields["Workstation"] = workstation
		fields["NT Response Length"] = uint64(binary.LittleEndian.Uint16(w[20:22]))
		fields["LM Response Length"] = uint64(binary.LittleEndian.Uint16(w[12:14]))
		fields["Session Key Length"] = uint64(binary.LittleEndian.Uint16(w[52:54]))
	default:
		return nil, false
	}
	return fields, true
}

func ntlmBuffer(w []byte, at, minOffset int) ([]byte, bool) {
	if at < 0 || at > len(w)-8 {
		return nil, false
	}
	length := int(binary.LittleEndian.Uint16(w[at:]))
	offset := int(binary.LittleEndian.Uint32(w[at+4:]))
	if length == 0 {
		return nil, true
	}
	if offset < minOffset || offset > len(w) || length > len(w)-offset {
		return nil, false
	}
	return w[offset : offset+length], true
}

func ntlmMessageString(w []byte, descriptorOffset int, flags uint32, minOffset int) (string, bool) {
	raw, ok := ntlmBuffer(w, descriptorOffset, minOffset)
	if !ok {
		return "", false
	}
	if flags&1 == 0 {
		return strings.TrimRight(string(raw), "\x00"), true
	}
	if len(raw)%2 != 0 {
		return "", false
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	return string(utf16.Decode(units)), true
}
