package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unicode"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

// clientHello returns a TLS record holding a ClientHello for the server name.
func clientHello(name string) []byte {
	sized := func(n int, data []byte) []byte {
		size := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
		return append(size[4-n:], data...)
	}
	sni := append([]byte{0, 0}, sized(2, sized(2, append([]byte{0}, sized(2, []byte(name))...)))...)
	body := append([]byte{3, 3}, make([]byte, 33)...) // version, random, empty session ID
	body = append(body, 0, 2, 0xc0, 0x2f, 1, 0)       // one cipher suite, null compression
	body = append(body, sized(2, sni)...)
	return append([]byte{22, 3, 1}, sized(2, append([]byte{1}, sized(3, body)...))...)
}

func TestDetailEscapesControlCharacters(t *testing.T) {
	var file bytes.Buffer
	w := pcapgo.NewWriter(&file)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, tcp := range []*layers.TCP{{Seq: 99, SYN: true}, {Seq: 100, Ack: 1, ACK: true, PSH: true}} {
		tcp.SrcPort, tcp.DstPort, tcp.Window = 40000, 443, 65535
		if !tcp.SYN {
			tcp.Payload = clientHello("a\x1b\x07\n\x7f\u009b\u202eb.test")
		}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IP{192, 0, 2, 1}, DstIP: net.IP{192, 0, 2, 2}}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
		packet := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(packet, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
			&layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}, ip, tcp, gopacket.Payload(tcp.Payload)))
		size := len(packet.Bytes())
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1, int64(i)), CaptureLength: size, Length: size}, packet.Bytes()))
	}
	input := filepath.Join(t.TempDir(), "tls.pcap")
	require.NoError(t, os.WriteFile(input, file.Bytes(), 0o600))

	var out bytes.Buffer
	require.NoError(t, run(context.Background(), []string{"-read", input, "-quiet", "-detail", "1"}, &out, io.Discard))
	require.Contains(t, out.String(), `SNI=a\u001b\u0007\u000a\u007f\u009b\u202eb.test`+"\n")
	for _, r := range out.String() {
		require.False(t, r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)), "raw %U in output", r)
	}
}

func TestEscapeControls(t *testing.T) {
	require.Equal(t, `a\u000ab\u001b\u202e é`, escapeControls("a\nb\x1b\u202e é", ""))
	require.Equal(t, "\uFFFD", escapeControls("\x9b", ""), "a raw C1 byte is not valid UTF-8")

	value := map[string]string{"name": "a\x1b\x7f\u009b\u202e\U000E0001b"}
	encoded, err := json.MarshalIndent(value, "", "  ")
	require.NoError(t, err)
	var decoded map[string]string
	require.NoError(t, json.Unmarshal([]byte(escapeControls(string(encoded), "\n")), &decoded))
	require.Equal(t, value, decoded)
}
