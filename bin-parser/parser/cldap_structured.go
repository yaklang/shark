package parser

import "bytes"

// The SearchRequest rule exposes the original BER length octets and scalar
// bytes. Read each bounded element once, projecting directly into the owned
// result. Any miss returns to the interpreter for its normal diagnostics.
type cldapElement struct {
	tag           byte
	length, value []byte
}

type cldapReader []byte

func (r *cldapReader) next() (cldapElement, bool) {
	b := *r
	if len(b) < 2 {
		return cldapElement{}, false
	}
	n, header := int(b[1]), 2
	if n >= 128 {
		width := n & 127
		if width == 0 || width > 4 || width > len(b)-2 {
			return cldapElement{}, false
		}
		header += width
		n = 0
		for _, octet := range b[2:header] {
			n = n<<8 | int(octet)
			// The entire input is bounded to 4 KiB. Reject an oversized
			// prefix before the next shift, even on 32-bit hosts.
			if n > len(b)-header {
				return cldapElement{}, false
			}
		}
	}
	if n > len(b)-header {
		return cldapElement{}, false
	}
	*r = b[header+n:]
	return cldapElement{b[0], b[1:header], b[header : header+n]}, true
}

func (el cldapElement) octets() []any {
	out := make([]any, len(el.length))
	for i, v := range el.length {
		out[i] = v
	}
	return out
}

func (r *cldapReader) number(tag byte, max uint32) (map[string]any, bool) {
	el, ok := r.next()
	if !ok || el.tag != tag || len(el.value) == 0 || len(el.value) > 4 || tag == 1 && len(el.value) != 1 {
		return nil, false
	}
	var n uint32
	for _, b := range el.value {
		n = n<<8 | uint32(b)
	}
	if n > max {
		return nil, false
	}
	return map[string]any{"Tag": el.tag, "Length": el.octets(), "Value": bytes.Clone(el.value)}, true
}

func (r *cldapReader) text() (map[string]any, bool) {
	el, ok := r.next()
	if !ok || el.tag != 4 {
		return nil, false
	}
	out := map[string]any{"Tag": el.tag, "Length": el.octets()}
	if len(el.value) > 0 {
		out["Value"] = string(el.value)
	}
	return out, true
}

func (r *cldapReader) filter(depth int) (map[string]any, bool) {
	el, ok := r.next()
	if !ok || len(el.value) == 0 || depth > 8 {
		return nil, false
	}
	out := map[string]any{"Type": el.tag, "Length": el.octets()}
	sub := cldapReader(el.value)
	switch el.tag {
	case 0x87:
		out["Present Attribute"] = string(el.value)
	case 0xa3, 0xa5, 0xa6, 0xa8:
		name, ok := sub.text()
		value, valid := sub.text()
		if !ok || !valid || len(sub) != 0 {
			return nil, false
		}
		out["Assertion"] = map[string]any{"Attribute Description": name, "Assertion Value": value}
	case 0xa0, 0xa1, 0xa2:
		var children []any
		for len(sub) > 0 {
			child, ok := sub.filter(depth + 1)
			if !ok || len(children) >= 32 {
				return nil, false
			}
			children = append(children, child)
		}
		if el.tag == 0xa2 && len(children) != 1 {
			return nil, false
		}
		out["Children"] = children
	default:
		return nil, false
	}
	return out, true
}

// Keep the optimization bounded. Larger, deeper and wider requests use the
// full rule, including any operator limits. No transport admission happens here.
func captureCLDAPStructured(w []byte) (map[string]any, bool) {
	if len(w) > 4096 {
		return nil, false
	}
	r := cldapReader(w)
	outer, ok := r.next()
	if !ok || outer.tag != 0x30 || len(r) != 0 {
		return nil, false
	}
	r = outer.value
	id, ok := r.number(2, ^uint32(0))
	if !ok || len(r) == 0 {
		return nil, false
	}
	message := map[string]any{"Message ID": id, "First Tag": r[0]}
	if r[0] == 4 {
		user, ok := r.next()
		if !ok || len(r) == 0 {
			return nil, false
		}
		message["User Length"] = user.octets()
		if len(user.value) > 0 {
			message["User"] = string(user.value)
		}
		message["Operation Tag"] = r[0]
	}
	op, ok := r.next()
	if !ok || op.tag != 0x63 || len(r) != 0 {
		return nil, false
	}
	r = op.value
	base, ok := r.text()
	if !ok {
		return nil, false
	}
	search := map[string]any{"Base Object": base}
	for _, field := range [...]struct {
		name string
		tag  byte
		max  uint32
	}{
		{"Scope", 10, 2}, {"Alias Mode", 10, 3}, {"Size Limit", 2, ^uint32(0)}, {"Time Limit", 2, ^uint32(0)}, {"Types Only", 1, 255},
	} {
		v, ok := r.number(field.tag, field.max)
		if !ok {
			return nil, false
		}
		search[field.name] = v
	}
	filter, ok := r.filter(1)
	if !ok {
		return nil, false
	}
	attrs, ok := r.next()
	if !ok || attrs.tag != 0x30 || len(r) != 0 {
		return nil, false
	}
	search["Filter"] = filter
	search["Attributes Tag"], search["Attributes Length"] = attrs.tag, attrs.octets()
	if len(attrs.value) > 0 {
		r = attrs.value
		var list []any
		for len(r) > 0 {
			name, ok := r.text()
			if !ok || len(list) >= 32 {
				return nil, false
			}
			list = append(list, name)
		}
		search["Attributes"] = list
	}
	message["Search Length"], message["Search"] = op.octets(), search
	return map[string]any{"Sequence Tag": outer.tag, "Message Length": outer.octets(), "Message": message}, true
}
