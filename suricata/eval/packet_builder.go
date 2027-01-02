package eval

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func buildTCPPacketBytes(src, dst string, srcPort, dstPort int, payload []byte) ([]byte, error) {
	if net.ParseIP(src) == nil || net.ParseIP(dst) == nil {
		return nil, fmt.Errorf("invalid packet endpoints %q -> %q", src, dst)
	}
	return PacketBuilder(
		WithEthernet_NextLayerType("ip"),
		WithEthernet_SrcMac("00:00:00:00:00:00"),
		WithEthernet_DstMac("00:00:00:00:00:00"),
		WithIPv4_SrcIP(src),
		WithIPv4_DstIP(dst),
		WithTCP_SrcPort(srcPort),
		WithTCP_DstPort(dstPort),
		WithPayload(payload),
	)
}

type buildConfig struct {
	srcMAC, dstMAC string
	nextLayer      string
	srcIP, dstIP   string
	ipID           uint16
	ttl            uint8
	srcPort        uint16
	dstPort        uint16
	flags          string
	payload        []byte
}

type Option func(*buildConfig)

func WithEthernet_NextLayerType(v string) Option { return func(c *buildConfig) { c.nextLayer = v } }
func WithEthernet_SrcMac(v string) Option        { return func(c *buildConfig) { c.srcMAC = v } }
func WithEthernet_DstMac(v string) Option        { return func(c *buildConfig) { c.dstMAC = v } }
func WithIPv4_SrcIP(v string) Option             { return func(c *buildConfig) { c.srcIP = v } }
func WithIPv4_DstIP(v string) Option             { return func(c *buildConfig) { c.dstIP = v } }
func WithIPv4_ID(v int) Option                   { return func(c *buildConfig) { c.ipID = uint16(v) } }
func WithIPv4_TTL(v int) Option                  { return func(c *buildConfig) { c.ttl = uint8(v) } }
func WithTCP_SrcPort(v int) Option               { return func(c *buildConfig) { c.srcPort = uint16(v) } }
func WithTCP_DstPort(v int) Option               { return func(c *buildConfig) { c.dstPort = uint16(v) } }
func WithTCP_Flags(v string) Option              { return func(c *buildConfig) { c.flags = v } }
func WithPayload(v []byte) Option                { return func(c *buildConfig) { c.payload = v } }

func parseMAC(s string) (net.HardwareAddr, error) {
	if s == "" {
		return net.HardwareAddr{0, 0, 0, 0, 0, 0}, nil
	}
	return net.ParseMAC(s)
}

func PacketBuilder(opts ...Option) ([]byte, error) {
	cfg := &buildConfig{ttl: 64}
	for _, o := range opts {
		if o != nil {
			o(cfg)
		}
	}
	srcMAC, err := parseMAC(cfg.srcMAC)
	if err != nil {
		return nil, err
	}
	dstMAC, err := parseMAC(cfg.dstMAC)
	if err != nil {
		return nil, err
	}
	eth := &layers.Ethernet{
		SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version: 4, IHL: 5, TTL: cfg.ttl, Id: cfg.ipID, Protocol: layers.IPProtocolTCP,
		SrcIP: net.ParseIP(cfg.srcIP).To4(),
		DstIP: net.ParseIP(cfg.dstIP).To4(),
	}
	if ip.SrcIP == nil || ip.DstIP == nil {
		return nil, fmt.Errorf("invalid IPv4 address")
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(cfg.srcPort),
		DstPort: layers.TCPPort(cfg.dstPort),
		Window:  65535,
	}
	flags := strings.ToLower(cfg.flags)
	if flags == "" {
		tcp.ACK = true
	}
	for _, f := range strings.Split(flags, ",") {
		switch strings.TrimSpace(f) {
		case "syn", "s":
			tcp.SYN = true
		case "ack", "a":
			tcp.ACK = true
		case "psh", "p":
			tcp.PSH = true
		case "fin", "f":
			tcp.FIN = true
		case "rst", "r":
			tcp.RST = true
		case "urg":
			tcp.URG = true
		case "12":
			tcp.SYN = true
			tcp.ACK = true
		}
	}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		return nil, err
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(cfg.payload)); err != nil {
		return nil, err
	}
	return append([]byte(nil), buf.Bytes()...), nil
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}
