package pcaputil

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// ldapSearchFilter renders the filter of a SearchRequest body in RFC 4515
// string form. It reports false when the body holds no well-formed filter.
func ldapSearchFilter(body []byte) (string, bool) {
	rest := body
	// baseObject, scope, derefAliases, sizeLimit, timeLimit, typesOnly
	for i := 0; i < 6; i++ {
		var err error
		if _, rest, err = ldapReadTLV(rest); err != nil {
			return "", false
		}
	}
	filter, _, err := ldapReadTLV(rest)
	if err != nil {
		return "", false
	}
	var b strings.Builder
	if !ldapWriteFilter(&b, filter, 0) {
		return "", false
	}
	return b.String(), true
}

var ldapFilterOperators = map[byte]string{0xa3: "=", 0xa5: ">=", 0xa6: "<=", 0xa8: "~="}

func ldapWriteFilter(b *strings.Builder, f ldapTLV, depth int) bool {
	if depth > 64 {
		return false
	}
	b.WriteByte('(')
	switch f.tag {
	case 0xa0, 0xa1, 0xa2:
		b.WriteByte("&|!"[f.tag-0xa0])
		for rest := f.value; len(rest) > 0; {
			child, next, err := ldapReadTLV(rest)
			if err != nil || !ldapWriteFilter(b, child, depth+1) {
				return false
			}
			rest = next
		}
	case 0x87:
		ldapEscapeFilterValue(b, f.value)
		b.WriteString("=*")
	case 0xa3, 0xa5, 0xa6, 0xa8:
		attr, rest, err := ldapReadTLV(f.value)
		if err != nil {
			return false
		}
		value, _, err := ldapReadTLV(rest)
		if err != nil {
			return false
		}
		ldapEscapeFilterValue(b, attr.value)
		b.WriteString(ldapFilterOperators[f.tag])
		ldapEscapeFilterValue(b, value.value)
	case 0xa4:
		return ldapWriteSubstrings(b, f.value)
	case 0xa9:
		return ldapWriteExtensible(b, f.value)
	default:
		return false
	}
	b.WriteByte(')')
	return true
}

// ldapWriteSubstrings writes attr=initial*any*final and the closing paren.
func ldapWriteSubstrings(b *strings.Builder, value []byte) bool {
	attr, rest, err := ldapReadTLV(value)
	if err != nil {
		return false
	}
	subs, _, err := ldapReadTLV(rest)
	if err != nil {
		return false
	}
	ldapEscapeFilterValue(b, attr.value)
	b.WriteByte('=')
	last := byte(0)
	for rest = subs.value; len(rest) > 0; {
		var s ldapTLV
		if s, rest, err = ldapReadTLV(rest); err != nil {
			return false
		}
		if s.tag != 0x80 {
			b.WriteByte('*')
		}
		ldapEscapeFilterValue(b, s.value)
		last = s.tag
	}
	if last != 0x82 {
		b.WriteByte('*')
	}
	b.WriteByte(')')
	return true
}

// ldapWriteExtensible writes [attr][:dn][:rule]:=value and the closing paren.
func ldapWriteExtensible(b *strings.Builder, value []byte) bool {
	var rule, attr, match []byte
	dn := false
	for rest := value; len(rest) > 0; {
		e, next, err := ldapReadTLV(rest)
		if err != nil {
			return false
		}
		switch e.tag {
		case 0x81:
			rule = e.value
		case 0x82:
			attr = e.value
		case 0x83:
			match = e.value
		case 0x84:
			dn = len(e.value) == 1 && e.value[0] != 0
		}
		rest = next
	}
	ldapEscapeFilterValue(b, attr)
	if dn {
		b.WriteString(":dn")
	}
	if rule != nil {
		b.WriteByte(':')
		ldapEscapeFilterValue(b, rule)
	}
	b.WriteString(":=")
	ldapEscapeFilterValue(b, match)
	b.WriteByte(')')
	return true
}

// ldapEscapeFilterValue applies RFC 4515 escaping, and also escapes control
// bytes and any byte of a value that is not valid UTF-8.
func ldapEscapeFilterValue(b *strings.Builder, v []byte) {
	valid := utf8.Valid(v)
	for _, c := range v {
		if c == '*' || c == '(' || c == ')' || c == '\\' || c < 0x20 || c == 0x7f || c >= 0x80 && !valid {
			fmt.Fprintf(b, "\\%02x", c)
			continue
		}
		b.WriteByte(c)
	}
}
