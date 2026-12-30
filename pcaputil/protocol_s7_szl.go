package pcaputil

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// Transport size of data whose length counts bytes rather than bits.
const s7OctetString = 9

// s7SZLFragment holds a Read SZL response that the CPU split over several
// userdata PDUs sharing one data unit reference.
type s7SZLFragment struct {
	ref  byte
	data []byte
}

// userdata projects the userdata parameter head and, for CPU function Read SZL
// (group 4, subfunction 1), the SZL list. Layouts it does not know add nothing:
// these keys are observations on top of the raw Parameter and Data.
func (s *binS7) userdata(dir int, p, data []byte, out map[string]any, bytesMax int) {
	if len(p) < 8 || p[0] != 0 || p[1] != 1 || p[2] != 0x12 || int(p[3]) != len(p)-4 || p[3] != 4 && p[3] != 8 {
		return
	}
	kind, group, sub := p[5]>>6, p[5]&0x3f, p[6]
	out["Userdata Type"] = [4]string{"push", "request", "response", "reserved"}[kind]
	out["Function Group"], out["Subfunction"], out["Sequence Number"] = group, sub, p[7]
	last := true
	if p[3] == 8 {
		last = p[9] == 0
		out["Data Unit Reference"], out["Last Data Unit"], out["Userdata Error Code"] = p[8], last, binary.BigEndian.Uint16(p[10:])
	}
	if len(data) < 4 {
		return
	}
	n := int(binary.BigEndian.Uint16(data[2:]))
	if n > len(data)-4 {
		return
	}
	out["Return Code"] = data[0]
	if group != 4 || sub != 1 {
		return
	}
	out["Userdata Service"] = "Read SZL"
	payload := data[4 : 4+n]
	if kind != 2 {
		if kind == 1 && data[0] == 0xff && data[1] == s7OctetString && len(payload) >= 4 {
			out["SZL ID"], out["SZL Index"] = binary.BigEndian.Uint16(payload), binary.BigEndian.Uint16(payload[2:])
		}
		return
	}
	if data[0] != 0xff || data[1] != s7OctetString || p[3] != 8 {
		s.szl[dir] = s7SZLFragment{}
		return
	}
	if prior := s.szl[dir]; prior.data != nil && prior.ref == p[8] && p[8] != 0 {
		if len(prior.data)+len(payload) > bytesMax {
			s.szl[dir] = s7SZLFragment{}
			return
		}
		payload = append(prior.data, payload...)
		out["SZL Reassembled"] = true
	}
	s.szl[dir] = s7SZLFragment{}
	if !last {
		// Reference zero names no sequence, so nothing could continue it.
		if p[8] != 0 {
			s.szl[dir] = s7SZLFragment{ref: p[8], data: bytes.Clone(payload)}
		}
		return
	}
	projectS7SZL(out, payload)
}

func projectS7SZL(out map[string]any, w []byte) {
	if len(w) < 8 {
		return
	}
	id, size, count := binary.BigEndian.Uint16(w), int(binary.BigEndian.Uint16(w[4:])), int(binary.BigEndian.Uint16(w[6:]))
	out["SZL ID"], out["SZL Index"], out["SZL Record Length"], out["SZL Record Count"] = id, binary.BigEndian.Uint16(w[2:]), uint16(size), uint16(count)
	records := w[8:]
	if size < 2 || count > len(records)/size {
		return
	}
	for i := 0; i < count; i++ {
		r := records[i*size : (i+1)*size]
		switch id & 0xff {
		case 0x11:
			s7ModuleIdentification(out, r)
		case 0x1c:
			s7ComponentIdentification(out, r)
		}
	}
}

// SZL-ID W#16#xy11: index, MlfB[20], BGTyp, Ausbg, Ausbe.
func s7ModuleIdentification(out map[string]any, r []byte) {
	if len(r) < 28 {
		return
	}
	ausbg, ausbe := binary.BigEndian.Uint16(r[24:]), binary.BigEndian.Uint16(r[26:])
	switch binary.BigEndian.Uint16(r) {
	case 0x0001:
		out["Order Number"], out["Module Type ID"] = s7Text(r[2:22]), binary.BigEndian.Uint16(r[22:])
	case 0x0006:
		out["Hardware Order Number"] = s7Text(r[2:22])
	case 0x0007:
		if ausbg>>8 == 'V' {
			out["Firmware Version"] = fmt.Sprintf("V%d.%d.%d", ausbg&0xff, ausbe>>8, ausbe&0xff)
		}
	}
}

var s7ComponentTexts = map[uint16]struct {
	name  string
	width int
}{
	1: {"PLC Name", 24}, 2: {"Module Name", 24}, 3: {"Plant Identification", 32}, 4: {"Copyright", 26},
	5: {"Serial Number", 24}, 7: {"Module Type Name", 32}, 8: {"Memory Card Serial Number", 32}, 0x0b: {"Location", 32},
}

// SZL-ID W#16#xy1C: index, then a 32-byte text or identifier field.
func s7ComponentIdentification(out map[string]any, r []byte) {
	if len(r) < 34 {
		return
	}
	index := binary.BigEndian.Uint16(r)
	if text, ok := s7ComponentTexts[index]; ok {
		out[text.name] = s7Text(r[2 : 2+text.width])
	} else if index == 9 {
		out["Manufacturer ID"], out["Profile ID"], out["Profile Specific Type"] = binary.BigEndian.Uint16(r[2:]), binary.BigEndian.Uint16(r[4:]), binary.BigEndian.Uint16(r[6:])
	}
}

// SZL strings are NUL or space padded to their fixed width.
func s7Text(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(bytes.TrimRight(b, " "))
}
