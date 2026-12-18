package pcaputil

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
)

// projectTLSFingerprints adds JA3 and JA4 for a ClientHello, or JA3S for a
// ServerHello, to info. body is the hello without its handshake header and
// network is the JA4 transport letter ('t' for TCP, 'q' for QUIC). JA4S and
// the rest of JA4+ use a different licence and are deliberately absent.
func projectTLSFingerprints(info map[string]any, typ byte, body []byte, network byte) {
	h, err := tlsHello(body, typ == 1)
	if err != nil {
		return
	}
	version := binary.BigEndian.Uint16(body)
	if typ == 2 {
		ja3s := fmt.Sprintf("%d,%d,%s", version, h.suite, tlsJoin(h.order, 10, "-"))
		info["JA3S"], info["JA3S String"] = tlsMD5(ja3s), ja3s
		return
	}
	suites := tlsU16List(h.suites)
	exts := tlsWithoutGREASE(h.order)
	groups := tlsU16List(tlsVector16(h.ext[10]))
	var formats []uint16
	if v := h.ext[11]; len(v) > 0 && int(v[0]) == len(v)-1 {
		for _, f := range v[1:] {
			formats = append(formats, uint16(f))
		}
	}
	ja3 := fmt.Sprintf("%d,%s,%s,%s,%s", version, tlsJoin(suites, 10, "-"), tlsJoin(exts, 10, "-"), tlsJoin(groups, 10, "-"), tlsJoin(formats, 10, "-"))
	info["JA3"], info["JA3 String"] = tlsMD5(ja3), ja3
	info["JA4"] = tlsJA4(h, version, suites, exts, network)
}

func tlsJA4(h *tlsHelloView, version uint16, suites, exts []uint16, network byte) string {
	if v := tlsU16List(tlsVector8(h.ext[43])); len(v) > 0 {
		version = slices.Max(v)
	}
	sni := byte('i')
	if _, ok := h.ext[0]; ok {
		sni = 'd'
	}
	a := fmt.Sprintf("%c%s%c%02d%02d%s", network, tlsJA4Version(version), sni, min(len(suites), 99), min(len(exts), 99), tlsJA4ALPN(h.ext[16]))
	sorted := slices.Clone(suites)
	slices.Sort(sorted)
	var c []uint16
	for _, e := range exts {
		if e != 0 && e != 16 {
			c = append(c, e)
		}
	}
	slices.Sort(c)
	extensions := tlsJoin(c, 16, ",")
	if sigs := tlsU16List(tlsVector16(h.ext[13])); len(sigs) > 0 {
		extensions += "_" + tlsJoin(sigs, 16, ",")
	}
	return a + "_" + tlsJA4Hash(tlsJoin(sorted, 16, ",")) + "_" + tlsJA4Hash(extensions)
}

func tlsJA4Version(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	}
	return "00"
}

// tlsJA4ALPN takes the first and last character of the first offered
// protocol, or of its hex form when either is not ASCII alphanumeric.
func tlsJA4ALPN(ext []byte) string {
	list := tlsVector16(ext)
	if len(list) == 0 || int(list[0]) > len(list)-1 || list[0] == 0 {
		return "00"
	}
	first := list[1 : 1+int(list[0])]
	a, b := first[0], first[len(first)-1]
	if !tlsAlphanumeric(a) || !tlsAlphanumeric(b) {
		s := hex.EncodeToString(first)
		a, b = s[0], s[len(s)-1]
	}
	return string([]byte{a, b})
}

func tlsAlphanumeric(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func tlsJA4Hash(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

func tlsMD5(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// tlsVector16 returns the body of a vector with a two-byte length prefix.
func tlsVector16(v []byte) []byte {
	if len(v) < 2 || int(binary.BigEndian.Uint16(v)) != len(v)-2 {
		return nil
	}
	return v[2:]
}

// tlsVector8 returns the body of a vector with a one-byte length prefix.
func tlsVector8(v []byte) []byte {
	if len(v) < 1 || int(v[0]) != len(v)-1 {
		return nil
	}
	return v[1:]
}

// tlsU16List decodes big-endian uint16 values, dropping GREASE (RFC 8701).
func tlsU16List(b []byte) []uint16 {
	var out []uint16
	for ; len(b) >= 2; b = b[2:] {
		if v := binary.BigEndian.Uint16(b); !tlsGREASE(v) {
			out = append(out, v)
		}
	}
	return out
}

func tlsWithoutGREASE(values []uint16) []uint16 {
	var out []uint16
	for _, v := range values {
		if !tlsGREASE(v) {
			out = append(out, v)
		}
	}
	return out
}

func tlsGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func tlsJoin(values []uint16, base int, sep string) string {
	const digits = "0123456789abcdef"
	b := make([]byte, 0, len(values)*6)
	for i, v := range values {
		if i > 0 {
			b = append(b, sep...)
		}
		if base == 16 {
			b = append(b, digits[v>>12], digits[v>>8&15], digits[v>>4&15], digits[v&15])
		} else {
			b = strconv.AppendUint(b, uint64(v), 10)
		}
	}
	return string(b)
}
