package pcaputil

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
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
		{"tftp", []byte("\x00\x01file\x00octet\x00")},
		{"radius", append([]byte{1, 1, 0, 26}, append(make([]byte, 16), 1, 6, 'u', 's', 'e', 'r')...)},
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
			require.Equal(t, "explicit-decode-as", events[0].Admission)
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

// selectionTestReplay replays UDP frames whose ports can differ per frame.
func selectionTestReplay(t *testing.T, frames [][]byte, opts ...CaptureOption) []*ProtocolEvent {
	t.Helper()
	var capture bytes.Buffer
	w := pcapgo.NewWriter(&capture)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, raw := range frames {
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1_700_000_000, int64(i)), CaptureLength: len(raw), Length: len(raw)}, raw))
	}
	events, stats, err := binReplay(t, capture.Bytes(), 1, opts...)
	require.NoError(t, err)
	require.Zero(t, stats.BufferedBytes)
	return events
}

func selectionTestSession(t *testing.T, port uint16, profile string) *captureSession {
	t.Helper()
	s, err := NewProtocolSessionWithOptions(DefaultParserBudget(), WithSessionTransport("udp"), WithSessionPorts(40000, port))
	require.NoError(t, err)
	t.Cleanup(func() { s.Close("done") })
	c := s.(*captureSession)
	if profile != "" {
		c.f.a.datagramDecodeAs = map[uint16]string{port: profile}
	}
	return c
}

func TestExplicitDatagramSelectionPrecedesSDPMedia(t *testing.T) {
	const port = 49170
	invite := "INVITE sip:b@example.test SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: selection\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\n"
	sdp := "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n"
	offer := l2tp3TestEthernet(t, []byte(fmt.Sprintf("%sContent-Length: %d\r\n\r\n%s", invite, len(sdp), sdp)), layers.IPProtocolUDP, "192.0.2.1", "192.0.2.2", 5060, 5060, false)
	// A DNS query whose identifier starts with RTP version 2 and payload type 0.
	query := append([]byte{0x80, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, []byte("\x07example\x04test\x00\x00\x01\x00\x01")...)
	for _, tc := range []struct {
		profile, protocol string
		wire              []byte
	}{
		{"", "rtp", query},
		{"dns", "dns", query},
		{"syslog", "", rtpPkt(0, 10, 100, 1)},
	} {
		t.Run("replay/"+tc.profile, func(t *testing.T) {
			var opts []CaptureOption
			if tc.profile != "" {
				opts = append(opts, WithProtocolDecodeAs("udp", port, tc.profile))
			}
			media := l2tp3TestEthernet(t, tc.wire, layers.IPProtocolUDP, "192.0.2.2", "192.0.2.1", 41000, port, false)
			events := selectionTestReplay(t, [][]byte{offer, media}, opts...)
			require.Len(t, events, 2)
			require.Equal(t, "sip", events[0].Protocol)
			require.Equal(t, tc.protocol, events[1].Protocol)
			if tc.protocol == tc.profile {
				require.Equal(t, "explicit-decode-as", events[1].Admission)
			}
		})
		t.Run("session/"+tc.profile, func(t *testing.T) {
			s := selectionTestSession(t, port, tc.profile)
			media := t20MediaParser(s.f.endpoints[1], "", 0)
			s.f.a.mediaIndex, s.f.a.mediaEntries = media.mediaIndex, media.mediaEntries
			events := s.Feed(0, time.Unix(100, 0), tc.wire).Events
			require.Len(t, events, 1)
			require.Equal(t, tc.protocol, events[0].Protocol)
		})
	}
}

func TestExplicitDatagramSelectionPrecedesL2TPv3(t *testing.T) {
	var frames [][]byte
	setup := l2tp3TestSetup(true, 100, 200, 300, 400, nil, nil, 0)
	directions := []int{0, 1, 0, 0, 1, 0}
	for i, w := range setup {
		frames = append(frames, l2tp3TestCarrier(t, w, true, directions[i], i == 0))
	}
	data := l2tp3TestData(true, 400, nil, 1)
	frames = append(frames, l2tp3TestCarrier(t, data, true, 0, false))
	l2tp := func(events []*ProtocolEvent) (n int) {
		for _, e := range events {
			if e.Protocol == "l2tp" {
				n++
			}
		}
		return n
	}
	t.Run("replay", func(t *testing.T) {
		require.Equal(t, len(frames), l2tp(selectionTestReplay(t, frames)))
		require.Equal(t, len(frames), l2tp(selectionTestReplay(t, frames, WithProtocolDecodeAs("udp", 40000, "l2tp"))))
		events := selectionTestReplay(t, frames, WithProtocolDecodeAs("udp", 40000, "syslog"))
		require.Len(t, events, len(frames))
		require.Zero(t, l2tp(events))
		// The selected port is the well-known one, used by the first frame only.
		events = selectionTestReplay(t, frames[:1], WithProtocolDecodeAs("udp", 1701, "syslog"))
		require.Len(t, events, 1)
		require.Equal(t, "unrecognized", events[0].Status)
	})
	t.Run("session", func(t *testing.T) {
		s := selectionTestSession(t, 1701, "")
		for i, w := range setup {
			require.Equal(t, 1, l2tp(s.Feed(directions[i], time.Unix(int64(100+i), 0), w).Events))
		}
		require.Equal(t, 1, l2tp(s.Feed(0, time.Unix(110, 0), data).Events), "the session is known")
		s.f.a.datagramDecodeAs = map[uint16]string{1701: "syslog"}
		for i, w := range [][]byte{data, setup[0]} {
			events := s.Feed(0, time.Unix(int64(120+i), 0), w).Events
			require.Len(t, events, 1)
			require.Equal(t, "unrecognized", events[0].Status)
		}
	})
}

func TestExplicitDatagramSelectionExcludesOversizeRefusals(t *testing.T) {
	sip := append([]byte("OPTIONS sip:b@example.test SIP/2.0\r\n"), bytes.Repeat([]byte("x"), 200)...)
	radius := append([]byte{1, 1, 0, 220}, make([]byte, 216)...)
	tftp := append([]byte("\x00\x01file\x00octet\x00"), make([]byte, 200)...)
	for _, tc := range []struct {
		protocol string
		port     uint16
		wire     []byte
	}{
		{"sip", 25060, sip},
		{"radius", 1812, radius},
		{"tftp", 69, tftp},
		{"tftp", 24069, tftp},
	} {
		t.Run(fmt.Sprintf("%s/%d", tc.protocol, tc.port), func(t *testing.T) {
			const client = 41707
			replay := func(opts ...CaptureOption) *ProtocolEvent {
				frame := l2tp3TestEthernet(t, tc.wire, layers.IPProtocolUDP, "192.0.2.1", "192.0.2.2", client, tc.port, false)
				events := selectionTestReplay(t, [][]byte{frame}, append(opts, WithProtocolBudget(128, 1<<20))...)
				require.Len(t, events, 1)
				require.Equal(t, "limited", events[0].Status)
				return events[0]
			}
			require.Equal(t, tc.protocol, replay().Protocol, "automatic refusal is unchanged")
			for _, port := range []uint16{client, tc.port} {
				e := replay(WithProtocolDecodeAs("udp", port, "syslog"))
				require.Empty(t, e.Protocol, "selected port %d", port)
				require.Empty(t, e.Profile)
				require.Zero(t, e.FlowID)
			}
			if tc.protocol == "sip" {
				for _, port := range []uint16{client, tc.port} {
					e := replay(WithProtocolDecodeAs("udp", port, "sip"))
					require.Equal(t, "sip", e.Protocol)
					require.Equal(t, "explicit-decode-as", e.Admission)
				}
			}
		})
	}
}

// A selection on the server's transfer port also applies to a known transfer.
func TestExplicitDatagramSelectionExcludesOversizeTFTPTransfer(t *testing.T) {
	const client, server = 41707, 24070
	frames := [][]byte{
		l2tp3TestEthernet(t, []byte("\x00\x01file\x00octet\x00"), layers.IPProtocolUDP, "192.0.2.1", "192.0.2.2", client, 69, false),
		l2tp3TestEthernet(t, append([]byte{0, 3, 0, 1}, make([]byte, 200)...), layers.IPProtocolUDP, "192.0.2.2", "192.0.2.1", server, client, false),
	}
	budget := WithProtocolBudget(128, 1<<20)
	oversize := func(events []*ProtocolEvent) *ProtocolEvent {
		for _, e := range events {
			if e.Status == "limited" {
				return e
			}
		}
		t.Fatal("no refused datagram")
		return nil
	}
	require.Equal(t, "tftp", oversize(selectionTestReplay(t, frames, budget)).Protocol)
	require.Empty(t, oversize(selectionTestReplay(t, frames, budget, WithProtocolDecodeAs("udp", server, "syslog"))).Protocol)
}
