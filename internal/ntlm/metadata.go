// Package ntlm decodes diagnostic metadata shared by NTLMSSP carriers.
package ntlm

import (
	"encoding/binary"
	"fmt"
	"unicode/utf16"
)

// Version returns the payload lower bound after the optional MS-NLMP VERSION.
// Only CHALLENGE and AUTHENTICATE carry the asset metadata projected here.
func Version(fields map[string]any, w []byte, flags uint32, header int) (int, bool) {
	if flags&0x02000000 == 0 {
		return header, true
	}
	if len(w) < header+8 {
		return 0, false
	}
	if header == 32 { // NEGOTIATE
		return header + 8, true
	}
	v := w[header : header+8]
	build := binary.LittleEndian.Uint16(v[2:])
	fields["Product Major Version"], fields["Product Minor Version"] = v[0], v[1]
	fields["Product Build"], fields["NTLM Revision"] = build, v[7]
	fields["Version"] = fmt.Sprintf("%d.%d.%d", v[0], v[1], build)
	return header + 8, true
}

// TargetInfo reads the CHALLENGE security buffer only. Do not publish a
// partial identity from a truncated or unterminated AV_PAIR sequence.
func TargetInfo(fields map[string]any, data []byte) {
	names := [...]string{"", "NetBIOS Computer Name", "NetBIOS Domain Name", "DNS Computer Name", "DNS Domain Name", "DNS Tree Name"}
	info := make(map[string]any)
	for len(data) >= 4 {
		id, n := binary.LittleEndian.Uint16(data), int(binary.LittleEndian.Uint16(data[2:]))
		data = data[4:]
		if n > len(data) {
			return
		}
		value := data[:n]
		data = data[n:]
		switch {
		case id == 0:
			if n == 0 && len(data) == 0 && len(info) != 0 {
				fields["Target Info"] = info
			}
			return
		case int(id) < len(names):
			name, err := UTF16(value)
			if err != nil || info[names[id]] != nil {
				return
			}
			info[names[id]] = name
		case id == 7:
			if n != 8 || info["Timestamp"] != nil {
				return
			}
			info["Timestamp"] = binary.LittleEndian.Uint64(value) // FILETIME, 100 ns since 1601 UTC.
		}
	}
}

// UTF16 validates the little-endian code units before decoding the string.
func UTF16(data []byte) (string, error) {
	if len(data)%2 != 0 {
		return "", fmt.Errorf("ntlm: odd UTF-16 string length")
	}
	units := make([]uint16, len(data)/2)
	for j := range units {
		units[j] = binary.LittleEndian.Uint16(data[j*2:])
	}
	for j := 0; j < len(units); j++ {
		if units[j] >= 0xd800 && units[j] <= 0xdbff {
			if j+1 >= len(units) || units[j+1] < 0xdc00 || units[j+1] > 0xdfff {
				return "", fmt.Errorf("ntlm: invalid UTF-16 surrogate")
			}
			j++
		} else if units[j] >= 0xdc00 && units[j] <= 0xdfff {
			return "", fmt.Errorf("ntlm: unpaired UTF-16 surrogate")
		}
	}
	return string(utf16.Decode(units)), nil
}
