package utils

import (
	"encoding/hex"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Max returns the larger of a and b.
func Max[T ~int | ~int64 | ~uint | ~uint32 | ~uint64](a, b T) T {
	if a > b {
		return a
	}
	return b
}

// Min returns the smaller of a and b.
func Min[T ~int | ~int64 | ~uint | ~uint32 | ~uint64](a, b T) T {
	if a < b {
		return a
	}
	return b
}

// EscapeInvalidUTF8Byte renders invalid UTF-8 bytes and non-space control
// characters as \xNN escapes.
func EscapeInvalidUTF8Byte(s []byte) string {
	var builder strings.Builder
	builder.Grow(len(s) + 20)
	start := 0
	for {
		r, size := utf8.DecodeRune(s[start:])
		if r == utf8.RuneError {
			if size == 0 {
				break
			}
			builder.WriteString("\\x")
			builder.WriteString(hex.EncodeToString([]byte{s[start]}))
		} else {
			if unicode.IsControl(r) && !unicode.IsSpace(r) {
				builder.WriteString("\\x")
				builder.WriteString(hex.EncodeToString([]byte{byte(r)}))
			} else {
				builder.WriteRune(r)
			}
		}
		start += size
	}
	return builder.String()
}

// IndexAllSubstrings returns [patternIndex, byteStart] pairs for every pattern
// occurrence in s.
func IndexAllSubstrings(s string, patterns ...string) (result [][2]int) {
	for i := 0; i < len(s); {
		matched := false
		for pi, p := range patterns {
			if p != "" && strings.HasPrefix(s[i:], p) {
				result = append(result, [2]int{pi, i})
				matched = true
				break
			}
		}
		if !matched {
			_, size := utf8.DecodeRuneInString(s[i:])
			if size <= 0 {
				size = 1
			}
			i += size
		} else {
			i++
		}
	}
	return result
}

// ParseStringToGeneralMap parses a JSON object into a map. Non-object input
// yields an empty map.
func ParseStringToGeneralMap(i any) map[string]any {
	s := strings.TrimSpace(InterfaceToString(i))
	if s == "" {
		return map[string]any{}
	}
	if out, ok := parseJSONMap(s); ok {
		return out
	}
	return map[string]any{}
}

func MapGetString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
		if v != nil {
			return fmt.Sprint(v)
		}
	}
	return ""
}

func MatchAnyOfSubString(i any, subStr ...string) bool {
	s := InterfaceToString(i)
	for _, sub := range subStr {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// IsPrivateIP reports whether ip is in a private/loopback/link-local range.
func IsPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	return false
}

func GetLocalIPAddressViaIface() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() && ipnet.IP.To4() != nil {
			return ipnet.IP.String()
		}
	}
	return ""
}

func GetLocalIPAddress() string {
	if ret := GetLocalIPAddressViaIface(); ret != "" {
		return ret
	}
	if ips, err := net.LookupIP(""); err == nil {
		for _, ip := range ips {
			if ip.To4() != nil {
				return ip.String()
			}
		}
	}
	return "127.0.0.1"
}

func GetRandomIPAddress() string {
	for {
		ip := fmt.Sprintf("%d.%d.%d.%d", 1+rand.Intn(254), rand.Intn(256), rand.Intn(256), rand.Intn(256))
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		if !IsPrivateIP(parsed) {
			return parsed.String()
		}
	}
}

func GetRandomLocalAddr() string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		addr := ln.Addr().String()
		_ = ln.Close()
		return addr
	}
	return fmt.Sprintf("127.0.0.1:%d", 10000+rand.Intn(50000))
}

func HostPort(host string, port any) string {
	return net.JoinHostPort(host, fmt.Sprint(port))
}

func IPv4ToUint32(ip net.IP) (uint32, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0, fmt.Errorf("not an IPv4 address")
	}
	return uint32(ip4[0])<<24 | uint32(ip4[1])<<16 | uint32(ip4[2])<<8 | uint32(ip4[3]), nil
}

// HostsFilter is a concurrency-safe set of IP/CIDR/host literals.
type HostsFilter struct {
	origin []string

	strActions []string
	ipActions  []func(ip net.IP) bool
	mutex      *sync.Mutex
}

func NewHostsFilter(excludeHosts ...string) *HostsFilter {
	f := &HostsFilter{origin: excludeHosts, mutex: new(sync.Mutex)}
	f.Add(excludeHosts...)
	return f
}

func (f *HostsFilter) createAction(h string) {
	defaultAction := func(t string) bool { return h == t }
	if ret := net.ParseIP(h); ret != nil {
		f.ipActions = append(f.ipActions, func(ip net.IP) bool { return ip.String() == ret.String() })
		return
	}
	_, netBlock, err := net.ParseCIDR(h)
	if err != nil {
		if strings.Count(h, "-") == 1 {
			rets := strings.Split(h, "-")
			startIP := net.ParseIP(rets[0])
			if startIP == nil {
				f.strActions = append(f.strActions, h)
				return
			}
			if strings.Count(rets[0], ".") == 3 {
				ipBlocks := strings.Split(rets[0], ".")
				startInt, err1 := parseInt64(ipBlocks[3])
				endInt, err2 := parseInt64(rets[1])
				if err1 != nil || err2 != nil || endInt > 256 || endInt < startInt {
					f.strActions = append(f.strActions, h)
					return
				}
				startIPInt, err := IPv4ToUint32(startIP.To4())
				if err != nil {
					f.strActions = append(f.strActions, h)
					return
				}
				additiveRange := endInt - startInt
				f.ipActions = append(f.ipActions, func(ret net.IP) bool {
					i, err := IPv4ToUint32(ret.To4())
					if err != nil {
						return defaultAction(ret.String())
					}
					return i >= startIPInt && (startIPInt+uint32(additiveRange)) >= i
				})
				return
			}
		}
		f.strActions = append(f.strActions, h)
		return
	}
	f.ipActions = append(f.ipActions, func(ip net.IP) bool { return netBlock.Contains(ip) })
}

func parseInt64(s string) (int64, error) {
	var n int64
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("bad int")
		}
		n = n*10 + int64(r-'0')
	}
	return n, nil
}

func ParseStringToHosts(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' })
	targets := make([]string, 0, len(fields))
	for _, h := range fields {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if ret := net.ParseIP(h); ret != nil {
			targets = append(targets, ret.String())
			continue
		}
		if _, _, err := net.ParseCIDR(h); err == nil {
			targets = append(targets, h)
			continue
		}
		targets = append(targets, h)
	}
	return targets
}

func (f *HostsFilter) Add(block ...string) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	for _, b := range block {
		for _, sub := range ParseStringToHosts(b) {
			f.createAction(strings.TrimSpace(sub))
		}
	}
}

func (f *HostsFilter) AddCIDR(cidr string) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.createAction(strings.TrimSpace(cidr))
}

func (f *HostsFilter) Contains(target string) bool {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	if len(f.ipActions) > 0 {
		if ret := net.ParseIP(target); ret != nil {
			for _, e := range f.ipActions {
				if e(ret) {
					return true
				}
			}
		}
	}
	for _, b := range f.strActions {
		if b == target {
			return true
		}
	}
	return false
}
