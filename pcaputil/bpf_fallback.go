package pcaputil

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// fallbackBPF is a pure-Go classic-BPF subset matcher used when no native
// libpcap driver is registered (CGO_ENABLED=0). It supports the common capture
// filter grammar emitted by sharkcli protocol shortcuts and display filters.
type fallbackBPF struct {
	link  layers.LinkType
	expr  bpfNode
	label string
}

func (f *fallbackBPF) Matches(ci gopacket.CaptureInfo, data []byte) bool {
	if f == nil || f.expr == nil {
		return true
	}
	info := packetBPFInfo{ci: ci}
	info.decode(f.link, data)
	return f.expr.eval(&info)
}

func compileFallbackBPF(link layers.LinkType, snaplen int, expr string) (NativeBPF, error) {
	tokens, err := tokenizeBPF(expr)
	if err != nil {
		return nil, err
	}
	if len(tokens) == 0 {
		return &fallbackBPF{link: link, expr: bpfTrue{}, label: expr}, nil
	}
	p := &bpfParser{tokens: tokens}
	node, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.tokens) {
		return nil, fmt.Errorf("invalid BPF expression near %q", p.tokens[p.pos])
	}
	return &fallbackBPF{link: link, expr: node, label: expr}, nil
}

type bpfToken struct {
	text   string
	quoted bool
}

func tokenizeBPF(expr string) ([]string, error) {
	var tokens []string
	for i := 0; i < len(expr); {
		c := expr[i]
		if unicode.IsSpace(rune(c)) {
			i++
			continue
		}
		switch c {
		case '(', ')', '!', '&', '|':
			if (c == '&' || c == '|') && i+1 < len(expr) && expr[i+1] == c {
				tokens = append(tokens, string([]byte{c, c}))
				i += 2
				continue
			}
			tokens = append(tokens, string(c))
			i++
		default:
			j := i
			for j < len(expr) {
				ch := expr[j]
				if unicode.IsSpace(rune(ch)) || ch == '(' || ch == ')' || ch == '&' || ch == '|' || ch == '!' {
					break
				}
				j++
			}
			if j == i {
				return nil, fmt.Errorf("invalid BPF syntax near %q", expr[i:])
			}
			tokens = append(tokens, expr[i:j])
			i = j
		}
	}
	return tokens, nil
}

type bpfNode interface{ eval(*packetBPFInfo) bool }
type bpfTrue struct{}

func (bpfTrue) eval(*packetBPFInfo) bool { return true }

type bpfAnd struct{ a, b bpfNode }

func (n bpfAnd) eval(info *packetBPFInfo) bool { return n.a.eval(info) && n.b.eval(info) }

type bpfOr struct{ a, b bpfNode }

func (n bpfOr) eval(info *packetBPFInfo) bool { return n.a.eval(info) || n.b.eval(info) }

type bpfNot struct{ a bpfNode }

func (n bpfNot) eval(info *packetBPFInfo) bool { return !n.a.eval(info) }

type bpfProto struct{ name string }

func (n bpfProto) eval(info *packetBPFInfo) bool {
	switch strings.ToLower(n.name) {
	case "ip", "ip4":
		return info.ipv4
	case "ip6", "ipv6":
		return info.ipv6
	case "arp":
		return info.arp
	case "tcp":
		return info.proto == uint8(layers.IPProtocolTCP)
	case "udp":
		return info.proto == uint8(layers.IPProtocolUDP)
	case "icmp":
		return info.ipv4 && info.proto == uint8(layers.IPProtocolICMPv4)
	case "icmp6", "icmpv6":
		return info.ipv6 && info.proto == uint8(layers.IPProtocolICMPv6)
	case "sctp":
		return info.proto == uint8(layers.IPProtocolSCTP)
	case "igmp":
		return info.ipv4 && info.proto == uint8(layers.IPProtocolIGMP)
	case "vlan":
		return info.vlan
	}
	return false
}

type bpfProtoField struct {
	ether bool
	ipv6  bool
	value uint16
}

func (n bpfProtoField) eval(info *packetBPFInfo) bool {
	if n.ether {
		return info.etherType != 0 && uint16(info.etherType) == n.value
	}
	if n.ipv6 {
		return info.ipv6 && uint16(info.proto) == n.value
	}
	return info.ipv4 && uint16(info.proto) == n.value
}

type bpfPort struct {
	transport string // "", "tcp", "udp", "sctp"
	dir       string // "", "src", "dst"
	port      uint16
}

func (n bpfPort) eval(info *packetBPFInfo) bool {
	if info.proto != uint8(layers.IPProtocolTCP) && info.proto != uint8(layers.IPProtocolUDP) && info.proto != uint8(layers.IPProtocolSCTP) {
		return false
	}
	if n.transport == "tcp" && info.proto != uint8(layers.IPProtocolTCP) {
		return false
	}
	if n.transport == "udp" && info.proto != uint8(layers.IPProtocolUDP) {
		return false
	}
	if n.transport == "sctp" && info.proto != uint8(layers.IPProtocolSCTP) {
		return false
	}
	switch n.dir {
	case "src":
		return info.hasPort && info.srcPort == n.port
	case "dst":
		return info.hasPort && info.dstPort == n.port
	default:
		return info.hasPort && (info.srcPort == n.port || info.dstPort == n.port)
	}
}

type bpfHost struct {
	dir string // "", "src", "dst"
	ip  net.IP
}

func (n bpfHost) eval(info *packetBPFInfo) bool {
	if n.ip == nil {
		return false
	}
	if n.dir == "src" {
		return n.ip.Equal(info.srcIP)
	}
	if n.dir == "dst" {
		return n.ip.Equal(info.dstIP)
	}
	return n.ip.Equal(info.srcIP) || n.ip.Equal(info.dstIP)
}

type packetBPFInfo struct {
	ci         gopacket.CaptureInfo
	etherType  layers.EthernetType
	vlan       bool
	ipv4, ipv6 bool
	arp        bool
	proto      uint8
	srcIP      net.IP
	dstIP      net.IP
	hasPort    bool
	srcPort    uint16
	dstPort    uint16
}

func (info *packetBPFInfo) decode(link layers.LinkType, raw []byte) {
	p := gopacket.NewPacket(raw, link, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	if p == nil {
		return
	}
	for _, layer := range p.Layers() {
		switch l := layer.(type) {
		case *layers.Ethernet:
			info.etherType = l.EthernetType
		case *layers.Dot1Q:
			info.vlan = true
			info.etherType = l.Type
		case *layers.LinuxSLL:
			info.etherType = l.EthernetType
		case *layers.ARP:
			info.arp = true
		case *layers.IPv4:
			info.ipv4 = true
			info.proto = uint8(l.Protocol)
			info.srcIP, info.dstIP = l.SrcIP, l.DstIP
		case *layers.IPv6:
			info.ipv6 = true
			info.proto = uint8(l.NextHeader)
			info.srcIP, info.dstIP = l.SrcIP, l.DstIP
		case *layers.TCP:
			info.hasPort, info.srcPort, info.dstPort = true, uint16(l.SrcPort), uint16(l.DstPort)
		case *layers.UDP:
			info.hasPort, info.srcPort, info.dstPort = true, uint16(l.SrcPort), uint16(l.DstPort)
		case *layers.SCTP:
			info.hasPort, info.srcPort, info.dstPort = true, uint16(l.SrcPort), uint16(l.DstPort)
		}
	}
}

type bpfParser struct {
	tokens []string
	pos    int
}

func (p *bpfParser) peek() string {
	if p.pos >= len(p.tokens) {
		return ""
	}
	return p.tokens[p.pos]
}
func (p *bpfParser) next() string {
	if p.pos >= len(p.tokens) {
		return ""
	}
	t := p.tokens[p.pos]
	p.pos++
	return t
}
func (p *bpfParser) accept(text string) bool {
	if strings.EqualFold(p.peek(), text) {
		p.pos++
		return true
	}
	return false
}
func (p *bpfParser) parseOr() (bpfNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.accept("or") || p.accept("||") {
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = bpfOr{left, right}
	}
	return left, nil
}
func (p *bpfParser) parseAnd() (bpfNode, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.accept("and") || p.accept("&&") {
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = bpfAnd{left, right}
	}
	return left, nil
}
func (p *bpfParser) parseUnary() (bpfNode, error) {
	if p.accept("not") || p.accept("!") {
		child, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return bpfNot{child}, nil
	}
	return p.parsePrimary()
}
func (p *bpfParser) parsePrimary() (bpfNode, error) {
	if p.accept("(") {
		node, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if !p.accept(")") {
			return nil, fmt.Errorf("unclosed BPF group")
		}
		return node, nil
	}
	if p.pos >= len(p.tokens) {
		return nil, fmt.Errorf("unexpected end of BPF expression")
	}
	tok := strings.ToLower(p.next())
	switch tok {
	case "ip", "ip4", "ip6", "ipv6", "arp", "tcp", "udp", "icmp", "icmp6", "icmpv6", "sctp", "igmp", "vlan":
		// Qualifiers may follow a protocol: "udp port 53", "tcp src port 80".
		if p.peek() != "" && p.pos < len(p.tokens) {
			next := strings.ToLower(p.peek())
			if next == "port" || next == "src" || next == "dst" || next == "portrange" || next == "host" || next == "net" || next == "proto" {
				base := tok
				return p.parseQualified(base)
			}
		}
		return bpfProto{tok}, nil
	case "port":
		return p.parsePort("")
	case "portrange":
		return p.parsePortRange("")
	case "host":
		return p.parseHost("")
	case "ether":
		if p.accept("proto") {
			val, err := p.parseNumber()
			if err != nil {
				return nil, err
			}
			return bpfProtoField{ether: true, value: val}, nil
		}
		return nil, fmt.Errorf("unsupported BPF ether keyword")
	case "src", "dst":
		dir := tok
		next := strings.ToLower(p.next())
		switch next {
		case "port":
			return p.parsePortDir(dir, "")
		case "portrange":
			return p.parsePortRangeDir(dir, "")
		case "host":
			return p.parseHost(dir)
		default:
			return nil, fmt.Errorf("unsupported BPF qualifier %s %s", tok, next)
		}
	default:
		return nil, fmt.Errorf("unsupported BPF primitive %q", tok)
	}
}

func (p *bpfParser) parseQualified(base string) (bpfNode, error) {
	next := strings.ToLower(p.peek())
	switch next {
	case "port":
		p.next()
		return p.parsePortDir("", base)
	case "portrange":
		p.next()
		return p.parsePortRangeDir("", base)
	case "src", "dst":
		dir := strings.ToLower(p.next())
		switch strings.ToLower(p.peek()) {
		case "port":
			p.next()
			return p.parsePortDir(dir, base)
		case "portrange":
			p.next()
			return p.parsePortRangeDir(dir, base)
		case "host":
			if base == "ip" || base == "ip4" || base == "ip6" {
				p.next()
				return p.parseHost(dir)
			}
		}
		return nil, fmt.Errorf("unsupported BPF qualifier %s %s", base, dir)
	case "host":
		if base == "ip" || base == "ip4" || base == "ip6" {
			p.next()
			return p.parseHost("")
		}
	case "proto":
		if base == "ip" || base == "ip6" {
			p.next()
			val, err := p.parseNumber()
			if err != nil {
				return nil, err
			}
			return bpfProtoField{ipv6: base == "ip6", value: val}, nil
		}
	}
	// Protocol followed by something unsupported.
	return nil, fmt.Errorf("unsupported BPF qualifier after %s: %s", base, next)
}

func (p *bpfParser) parsePort(transport string) (bpfNode, error) {
	return p.parsePortDir("", transport)
}
func (p *bpfParser) parsePortDir(dir, transport string) (bpfNode, error) {
	val, err := p.parseNumber()
	if err != nil {
		return nil, err
	}
	return bpfPort{transport: transport, dir: dir, port: uint16(val)}, nil
}
func (p *bpfParser) parsePortRange(transport string) (bpfNode, error) {
	return p.parsePortRangeDir("", transport)
}
func (p *bpfParser) parsePortRangeDir(dir, transport string) (bpfNode, error) {
	tok := p.next()
	parts := strings.SplitN(tok, "-", 2)
	if len(parts) != 2 {
		// Some expressions split range with spaces around '-': consume one more.
		if tok == "-" {
			return nil, fmt.Errorf("invalid BPF portrange")
		}
		if p.peek() == "-" {
			p.next()
			parts = []string{tok, p.next()}
		} else {
			return nil, fmt.Errorf("invalid BPF portrange %q", tok)
		}
	}
	lo, err := strconv.ParseUint(parts[0], 0, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid BPF port %q", parts[0])
	}
	hi, err := strconv.ParseUint(parts[1], 0, 16)
	if err != nil || hi < lo {
		return nil, fmt.Errorf("invalid BPF portrange %q", tok)
	}
	// Expand range into an OR chain for the bounded port space.
	var node bpfNode
	for port := lo; port <= hi; port++ {
		part := bpfPort{transport: transport, dir: dir, port: uint16(port)}
		if node == nil {
			node = part
		} else {
			node = bpfOr{node, part}
		}
	}
	return node, nil
}
func (p *bpfParser) parseHost(dir string) (bpfNode, error) {
	tok := p.next()
	ip := net.ParseIP(tok)
	if ip == nil {
		return nil, fmt.Errorf("invalid BPF host %q", tok)
	}
	return bpfHost{dir: dir, ip: ip}, nil
}
func (p *bpfParser) parseNumber() (uint16, error) {
	tok := p.next()
	if tok == "" {
		return 0, fmt.Errorf("missing BPF number")
	}
	v, err := strconv.ParseUint(tok, 0, 16)
	if err != nil {
		// Named ethertypes commonly used in filters.
		switch strings.ToLower(tok) {
		case "ipv4", "ip":
			return 0x0800, nil
		case "ipv6":
			return 0x86dd, nil
		case "arp":
			return 0x0806, nil
		}
		return 0, fmt.Errorf("invalid BPF number %q", tok)
	}
	return uint16(v), nil
}
