// Package ntlm decodes diagnostic metadata shared by NTLMSSP carriers.
package ntlm

import (
	"encoding/binary"
	"fmt"

	"github.com/yaklang/shark/internal/codec"
)

// version returns the payload lower bound after the optional MS-NLMP VERSION.
// Only CHALLENGE and AUTHENTICATE carry the asset metadata projected here.
func version(fields map[string]any, w []byte, flags uint32, header int) (int, bool) {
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

// targetInfo reads the CHALLENGE security buffer only. Do not publish a
// partial identity from a truncated or unterminated AV_PAIR sequence.
func targetInfo(fields map[string]any, data []byte) {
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
			name, err := codec.DecodeUTF16(binary.LittleEndian, value)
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
