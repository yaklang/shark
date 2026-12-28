package pcaputil

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestKerberosContextPresentationPreservesMalformedBoundaries(t *testing.T) {
	for _, tc := range []struct {
		raw     []byte
		context bool
	}{{[]byte{0x6b, 0}, true}, {[]byte{0x6b, 2, 4, 0}, true}, {[]byte{0x6b, 4, 0x30, 0}, false}, {[]byte{0x6b, 0, 0}, false}} {
		e := &ProtocolEvent{Protocol: "kerberos", Rule: "application-layer.kerberos_fields", Entry: "KerberosMessageFields", Status: "malformed", Error: "prior decoder diagnostic", Raw: tc.raw}
		e.finalizeEvidence()
		if tc.context {
			require.Equal(t, "context-required", e.Status)
			require.Equal(t, string(ErrContextRequired), e.ExpertCode)
			require.Empty(t, e.Error)
			for _, word := range []string{"error", "malformed", "失败"} {
				require.NotContains(t, strings.ToLower(e.Summary), word)
			}
			require.Equal(t, []any{"context-required"}, e.DisplayFields()["status"])
		} else {
			require.Equal(t, "malformed", e.Status)
			require.NotEmpty(t, e.Error)
		}
	}
}

func TestKerberosContextCountersAgreeAcrossDeferredTCPAndUDP(t *testing.T) {
	for _, deferred := range []bool{false, true} {
		for _, transport := range []string{"tcp", "udp"} {
			opaque := []byte{0x6b, 0}
			broken := []byte{0x6b, 4, 0x30, 0}
			var capture []byte
			if transport == "udp" {
				capture = sessionDatagramPCAP(t, []sessionStep{{dir: 0, wire: opaque}, {dir: 0, wire: broken}}, 88)
			} else {
				var messages []byte
				for _, raw := range [][]byte{opaque, broken} {
					var size [4]byte
					binary.BigEndian.PutUint32(size[:], uint32(len(raw)))
					messages = append(messages, size[:]...)
					messages = append(messages, raw...)
				}
				capture = binTestPcap(t, []tcpStep{{seq: 0, syn: true}, {seq: 1, data: string(messages)}}, 88, false, false)
			}
			events, stats, err := binReplay(t, capture, 1, WithBinParserDeferred(deferred))
			require.NoError(t, err)
			require.Len(t, events, 2, transport)
			require.Equal(t, "context-required", events[0].Status)
			require.Empty(t, events[0].Error)
			require.Equal(t, []any{string(ErrContextRequired)}, events[0].DisplayFields()["expert"])
			require.Equal(t, "malformed", events[1].Status)
			require.EqualValues(t, 1, stats.ContextRequired)
			require.EqualValues(t, 1, stats.Malformed)
			require.Zero(t, stats.Deferred)
		}
	}
}

func krbWireTestTLV(tag byte, parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	w := []byte{tag}
	switch {
	case len(body) < 128:
		w = append(w, byte(len(body)))
	case len(body) < 256:
		w = append(w, 0x81, byte(len(body)))
	default:
		w = append(w, 0x82, byte(len(body)>>8), byte(len(body)))
	}
	return append(w, body...)
}

func krbWireTestCtx(id byte, inner []byte) []byte {
	return krbWireTestTLV(0xa0+id, inner)
}

func krbWireTestPrincipal(realmHost string) []byte {
	return krbWireTestTLV(
		0x30,
		krbWireTestCtx(0, []byte{0x02, 0x01, 0x02}),
		krbWireTestCtx(1, krbWireTestTLV(0x30, krbWireTestTLV(0x1b, []byte("krbtgt")), krbWireTestTLV(0x1b, []byte(realmHost)))),
	)
}

func krbWireTestEncrypted(cipherLen int) []byte {
	cipher := make([]byte, cipherLen)
	for i := range cipher {
		cipher[i] = byte(0x50 + (i % 37))
	}
	return krbWireTestTLV(
		0x30,
		krbWireTestCtx(0, []byte{0x02, 0x01, 0x17}),
		krbWireTestCtx(2, krbWireTestTLV(0x04, cipher)),
	)
}

func krbWireTestTicket(cipherLen int) []byte {
	return krbWireTestTLV(
		0x61,
		krbWireTestTLV(
			0x30,
			krbWireTestCtx(0, []byte{0x02, 0x01, 0x05}),
			krbWireTestCtx(1, krbWireTestTLV(0x1b, []byte("EXAMPLE.COM"))),
			krbWireTestCtx(2, krbWireTestPrincipal("EXAMPLE.COM")),
			krbWireTestCtx(3, krbWireTestEncrypted(cipherLen)),
		),
	)
}

func TestKerberosAPMessagesAndPortASN1GuardAgainstHeuristicTURN(t *testing.T) {
	apReq := krbWireTestTLV(
		0x6e,
		krbWireTestTLV(
			0x30,
			krbWireTestCtx(0, []byte{0x02, 0x01, 0x05}),
			krbWireTestCtx(1, []byte{0x02, 0x01, 0x0e}),
			krbWireTestCtx(2, krbWireTestTLV(0x03, []byte{0x00, 0x20, 0x00, 0x00, 0x00})),
			krbWireTestCtx(3, krbWireTestTicket(160)),
			krbWireTestCtx(4, krbWireTestEncrypted(96)),
		),
	)
	apRep := krbWireTestTLV(
		0x6f,
		krbWireTestTLV(
			0x30,
			krbWireTestCtx(0, []byte{0x02, 0x01, 0x05}),
			krbWireTestCtx(1, []byte{0x02, 0x01, 0x0f}),
			krbWireTestCtx(2, krbWireTestEncrypted(272)),
		),
	)
	asRep := krbWireTestTLV(
		0x6b,
		krbWireTestTLV(
			0x30,
			krbWireTestCtx(0, []byte{0x02, 0x01, 0x05}),
			krbWireTestCtx(1, []byte{0x02, 0x01, 0x0b}),
			krbWireTestCtx(3, krbWireTestTLV(0x1b, []byte("EXAMPLE.COM"))),
			krbWireTestCtx(4, krbWireTestPrincipal("EXAMPLE.COM")),
			krbWireTestCtx(5, krbWireTestTicket(120)),
			krbWireTestCtx(6, krbWireTestEncrypted(96)),
		),
	)
	krbPriv := krbWireTestTLV(
		0x75,
		krbWireTestTLV(
			0x30,
			krbWireTestCtx(0, []byte{0x02, 0x01, 0x05}),
			krbWireTestCtx(1, []byte{0x02, 0x01, 0x15}),
			krbWireTestCtx(3, krbWireTestEncrypted(272)),
		),
	)

	require.True(t, validTURNChannelDataDatagram(apReq))
	require.True(t, validTURNChannelDataDatagram(apRep))
	require.True(t, validTURNChannelDataDatagram(krbPriv))
	require.True(t, kerberosWireEvidence(apReq, 1<<20))
	require.True(t, kerberosWireEvidence(apRep, 1<<20))
	require.True(t, kerberosWireEvidence(asRep, 1<<20))

	for _, port := range []layers.UDPPort{88, 10088} {
		capture := sessionDatagramPCAP(t, []sessionStep{
			{dir: 0, wire: apReq},
			{dir: 1, wire: apRep},
			{dir: 1, wire: asRep},
		}, port)
		events, stats, err := binReplay(t, capture, 1)
		require.NoError(t, err)
		require.Len(t, events, 3)
		for i, wantSummary := range []string{"AP-REQ", "AP-REP", "AS-REP"} {
			require.Equal(t, "kerberos", events[i].Protocol)
			require.Equal(t, "decoded", events[i].Status)
			require.Contains(t, events[i].Summary, wantSummary)
		}
		require.Zero(t, stats.ContextRequired)
	}

	var tcpStream []byte
	for _, pdu := range [][]byte{apReq, apRep} {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(pdu)))
		tcpStream = append(tcpStream, hdr[:]...)
		tcpStream = append(tcpStream, pdu...)
	}
	tcpCapture := binTestPcap(t, []tcpStep{{seq: 0, syn: true}, {seq: 1, data: string(tcpStream)}}, 88, false, false)
	tcpEvents, _, err := binReplay(t, tcpCapture, 1)
	require.NoError(t, err)
	require.Len(t, tcpEvents, 2)
	require.Equal(t, "kerberos", tcpEvents[0].Protocol)
	require.Equal(t, "decoded", tcpEvents[0].Status)
	require.Contains(t, tcpEvents[0].Summary, "AP-REQ")
	require.Equal(t, "kerberos", tcpEvents[1].Protocol)
	require.Equal(t, "decoded", tcpEvents[1].Status)
	require.Contains(t, tcpEvents[1].Summary, "AP-REP")

	for _, port := range []layers.UDPPort{88, 464} {
		capture := sessionDatagramPCAP(t, []sessionStep{{dir: 0, wire: krbPriv}}, port)
		events, _, err := binReplay(t, capture, 1)
		require.NoError(t, err)
		for _, ev := range events {
			require.NotEqual(t, "turn", ev.Protocol, "port %d ASN.1 datagram must not be misclassified as TURN", port)
		}
	}

	explicitCapture := sessionDatagramPCAP(t, []sessionStep{{dir: 0, wire: krbPriv}}, 88)
	explicitEvents, _, err := binReplay(t, explicitCapture, 1, WithProtocolDecodeAs("udp", 88, "turn"))
	require.NoError(t, err)
	require.Len(t, explicitEvents, 1)
	require.Equal(t, "turn", explicitEvents[0].Protocol)
	require.Equal(t, "context-required", explicitEvents[0].Status)
}
