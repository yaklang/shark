package pcaputil

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestExplicitDatagramSelectionExcludesAutomaticDecoders(t *testing.T) {
	const port = 24443
	dhcp := make([]byte, 241)
	dhcp[0], dhcp[1], dhcp[2] = 1, 1, 6
	copy(dhcp[236:], []byte{0x63, 0x82, 0x53, 0x63, 0xff})
	for _, tc := range []struct {
		protocol string
		wire     []byte
	}{
		{"quic", rfc9001ClientInitial()},
		{"rdpudp", carrierTestSYN(false, 1000, 0xffffffff)},
		{"kerberos", []byte{0x6a, 0x0c, 0x30, 0x0a, 0xa1, 3, 2, 1, 5, 0xa2, 3, 2, 1, 10}},
		{"dhcp", dhcp},
		{"stun", stunTestMessage(1, 0, 1)},
		{"coap", []byte{0x40, 1, 0, 1, 0xb1, 'a'}},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			capture := t20UDPCapture(t, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), 41707, port, tc.wire)
			for _, deferred := range []bool{false, true} {
				events, _, err := binReplay(t, capture, 1, WithProtocolDeferred(deferred))
				require.NoError(t, err)
				require.NotEmpty(t, events)
				require.Equal(t, tc.protocol, events[0].Protocol, "automatic detection is unchanged")

				events, stats, err := binReplay(t, capture, 1, WithProtocolDeferred(deferred), WithProtocolDecodeAs("udp", port, "syslog"))
				require.NoError(t, err)
				require.Len(t, events, 1)
				require.Equal(t, "unrecognized", events[0].Status)
				require.Empty(t, events[0].Protocol)
				require.Equal(t, tc.wire, events[0].Raw)
				require.Zero(t, stats.BufferedBytes)

				events, _, err = binReplay(t, capture, 1, WithProtocolDeferred(deferred), WithProtocolDecodeAs("udp", port+1, "syslog"))
				require.NoError(t, err)
				require.NotEmpty(t, events)
				require.Equal(t, tc.protocol, events[0].Protocol, "selection applies only to its port")
			}
		})
	}
}

func TestExplicitDatagramSelectionKeepsItsOwnDecoder(t *testing.T) {
	const port = 24443
	malformedDHCP := make([]byte, 240)
	malformedDHCP[0] = 2
	copy(malformedDHCP[236:], []byte{0x63, 0x82, 0x53, 0x63})
	for _, tc := range []struct {
		profile, protocol string
		wire              []byte
	}{
		{"dhcp", "dhcp", malformedDHCP},
		{"stun", "stun", stunTestMessage(1, 0, 1)},
		{"turn", "stun", stunTestMessage(1, 0, 1)},
		{"syslog", "syslog", []byte("<34>1 2003-10-11T22:14:15.003Z host app - - - ok")},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			capture := t20UDPCapture(t, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), 41707, port, tc.wire)
			events, _, err := binReplay(t, capture, 1, WithProtocolDecodeAs("udp", port, tc.profile))
			require.NoError(t, err)
			require.Len(t, events, 1)
			require.Equal(t, tc.protocol, events[0].Protocol)
		})
	}
}

func TestExplicitSessionSelectionExcludesQUIC(t *testing.T) {
	s, err := NewProtocolSessionWithOptions(DefaultParserBudget(), WithSessionTransport("udp"), WithSessionPorts(41707, 9600), WithSessionFINS(9600))
	require.NoError(t, err)
	defer s.Close("done")
	for _, e := range s.Feed(0, time.Unix(100, 0), rfc9001ClientInitial()).Events {
		require.NotEqual(t, "quic", e.Protocol)
	}
}
