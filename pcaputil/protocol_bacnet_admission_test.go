package pcaputil

import (
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func bacnetSessionFeed(t *testing.T, budget ParserBudget, port uint16, wire []byte) (ProbeResult, *ProtocolEvent) {
	t.Helper()
	s, err := NewProtocolSessionWithOptions(budget, WithSessionTransport("udp"), WithSessionPorts(40000, port))
	require.NoError(t, err)
	defer s.Close("done")
	probe := s.Probe(wire)
	events := s.Feed(0, time.Unix(1, 0), wire).Events
	require.Len(t, events, 1)
	return probe, events[0]
}

// A message without an APDU constrains only a few bytes, which other UDP
// traffic repeats: each of these is refused away from a BACnet port.
func TestBACnetWithoutAPDUNeedsPort(t *testing.T) {
	rtp := append([]byte{0x81, 0x0c, 0, 35, 0, 1, 2, 3, 9, 8, 7, 6, 5, 4, 3, 2}, make([]byte, 19)...)
	for name, wire := range map[string][]byte{
		"read-bdt":           bacnetTestPacket(0x02, nil),
		"bvlc-result":        bacnetTestPacket(0x00, []byte{0, 0}),
		"register-foreign":   bacnetTestPacket(0x05, []byte{0, 60}),
		"secure-bvll-or-rtp": rtp,
		"virtual-resolution": {0x82, 6, 0, 7, 0xaa, 0xbb, 0xcc},
		"secure-bvll6":       append([]byte{0x82, 0x0b, 0, 35}, make([]byte, 31)...),
		"network-message":    bacnetTestPacket(0x0b, []byte{1, 0x80, 0x12}),
		"proprietary":        bacnetTestPacket(0x0b, []byte{1, 0x80, 0x80, 0, 42, 9, 9}),
	} {
		t.Run(name, func(t *testing.T) {
			for _, port := range []uint16{5004, 0xbabf, 0xbad0} {
				probe, e := bacnetSessionFeed(t, DefaultParserBudget(), port, wire)
				require.NotEqual(t, "bacnet", probe.Protocol, port)
				require.NotEqual(t, "bacnet", e.Protocol, port)
			}
			for _, port := range []uint16{0xbac0, 0xbacf} {
				probe, e := bacnetSessionFeed(t, DefaultParserBudget(), port, wire)
				require.Equal(t, "bacnet", probe.Protocol, port)
				require.Equal(t, "bacnet", e.Protocol, port)
				require.Equal(t, "wire-and-port-hint", e.Admission)
			}

			capture := sessionDatagramPCAP(t, []sessionStep{{dir: 0, wire: wire}, {dir: 1, wire: wire}}, layers.UDPPort(5004))
			events, _, err := binReplay(t, capture, 1)
			require.NoError(t, err)
			for _, e := range events {
				require.NotEqual(t, "bacnet", e.Protocol)
			}
			events, _, err = binReplay(t, capture, 1, WithProtocolDecodeAs("udp", 5004, "bacnet"))
			require.NoError(t, err)
			require.Len(t, events, 2)
			for _, e := range events {
				require.Equal(t, "bacnet", e.Protocol)
				require.Equal(t, "decoded", e.Status, e.Error)
				require.Equal(t, "explicit-decode-as", e.Admission)
			}
		})
	}
}

func TestBACnetAPDUOnAnyPort(t *testing.T) {
	for name, wire := range map[string][]byte{
		"local":     bacnetTestPacket(0x0b, []byte{1, 0, 0x10, 8}),
		"routed":    bacnetTestPacket(0x0b, []byte{1, 8, 0, 3, 1, 0x6c, 0x10, 8}),
		"forwarded": bacnetTestPacket(0x04, []byte{10, 0, 0, 7, 0xba, 0xc1, 1, 0, 0x10, 8}),
		"ipv6":      {0x82, 2, 0, 11, 0, 4, 0xd2, 1, 0, 0x10, 8},
	} {
		probe, e := bacnetSessionFeed(t, DefaultParserBudget(), 5004, wire)
		require.Equal(t, "bacnet", probe.Protocol, name)
		require.Equal(t, "Who-Is", e.Session["Service"], name)
		require.Equal(t, "wire-signature", e.Admission, name)
	}
}

func TestBACnetDecodeAsStillValidates(t *testing.T) {
	capture := sessionDatagramPCAP(t, []sessionStep{{dir: 0, wire: bacnetTestPacket(0x02, []byte{0})}}, layers.UDPPort(5004))
	events, _, err := binReplay(t, capture, 1, WithProtocolDecodeAs("udp", 5004, "bacnet"))
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Equal(t, "unrecognized", events[0].Status)
}

func TestBACnetInstanceCollectionBudget(t *testing.T) {
	budget := DefaultParserBudget()
	budget.MaxCollectionElements = 4
	repeat := func(head, item []byte, n int) []byte {
		for range n {
			head = append(head, item...)
		}
		return head
	}
	network := func(kind byte, n int) []byte {
		return bacnetTestPacket(0x0b, repeat([]byte{1, 0x80, kind}, []byte{0, 7}, n))
	}
	routing := func(kind byte, n int) []byte {
		return bacnetTestPacket(0x0b, repeat([]byte{1, 0x80, kind, byte(n)}, []byte{0, 7, 1, 0}, n))
	}
	table := func(function byte, n int) []byte {
		return bacnetTestPacket(function, make([]byte, 10*n))
	}
	for name, build := range map[string]func(int) []byte{
		"write-bdt":        func(n int) []byte { return table(1, n) },
		"read-bdt-ack":     func(n int) []byte { return table(3, n) },
		"read-fdt-ack":     func(n int) []byte { return table(7, n) },
		"i-am-router":      func(n int) []byte { return network(1, n) },
		"router-busy":      func(n int) []byte { return network(4, n) },
		"router-available": func(n int) []byte { return network(5, n) },
		"routing-init":     func(n int) []byte { return routing(6, n) },
		"routing-ack":      func(n int) []byte { return routing(7, n) },
	} {
		t.Run(name, func(t *testing.T) {
			for n, want := range map[int]string{4: "bacnet", 5: ""} {
				probe, e := bacnetSessionFeed(t, budget, bacnetIPv4UDPPort, build(n))
				require.Equal(t, want, probe.Protocol, n)
				require.Equal(t, want, e.Protocol, n)
			}
			_, e := bacnetSessionFeed(t, DefaultParserBudget(), bacnetIPv4UDPPort, build(5))
			require.Equal(t, "bacnet", e.Protocol, "the default budget admits five")
		})
	}
	_, e := bacnetSessionFeed(t, DefaultParserBudget(), bacnetIPv4UDPPort, network(1, 5000))
	require.NotEqual(t, "bacnet", e.Protocol)
}
