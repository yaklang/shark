package flowrecord

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/pcapio"
)

func TestCommunityIDV1Vectors(t *testing.T) {
	v4a, v4b := netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("5.6.7.8")
	v6a, v6b := netip.MustParseAddr("fe80:1:203:405:607:809:a0b:c0d"), netip.MustParseAddr("fe80:1011:1213:1415:1617:1819:1a1b:1c1d")
	for _, tc := range []struct {
		proto        layers.IPProtocol
		src, dst     netip.Addr
		sport, dport uint16
		want         string
	}{
		{layers.IPProtocolTCP, v4a, v4b, 1122, 3344, "1:wCb3OG7yAFWelaUydu0D+125CLM="},
		{layers.IPProtocolTCP, v4b, v4a, 3344, 1122, "1:wCb3OG7yAFWelaUydu0D+125CLM="},
		{layers.IPProtocolUDP, v4a, v4b, 1122, 3344, "1:0Mu9InQx6z4ZiCZM/7HXi2WMhOg="},
		{layers.IPProtocolSCTP, v4a, v4b, 1122, 3344, "1:EKt4MsxuyaE6mL+hmrEkQ9csDD8="},
		{layers.IPProtocolICMPv4, v4a, v4b, 8, 0, "1:crodRHL2FEsHjbv3UkRrfbs4bZ0="},
		{layers.IPProtocolICMPv6, v6a, v6b, 128, 0, "1:0bf7hyMJUwt3fMED7z8LIfRpBeo="},
		{layers.IPProtocol(46), v4a, v4b, 0, 0, "1:ikv3kmf89luf73WPz1jOs49S768="},
	} {
		require.Equal(t, tc.want, CommunityID(tc.proto, tc.src, tc.dst, tc.sport, tc.dport))
	}
}

func TestRecorderCapacityAndProtocolFill(t *testing.T) {
	var records []*FlowRecord
	r := NewRecorder(RecorderOptions{
		Replay: true,
		Limits: FlowRecordLimits{MaxFlows: 2, IdleTimeout: 10 * time.Second},
		Handlers: []func(*FlowRecord){func(rec *FlowRecord) {
			records = append(records, rec)
		}},
	})
	base := time.Unix(1000, 0)
	r.ObserveDatagram(pcapio.CaptureDomain{}, 0, layers.IPProtocolUDP, net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.9"), 1001, 53, 60, base)
	r.NoteDatagramProtocol(pcapio.CaptureDomain{}, "10.0.0.1:1001", "10.0.0.9:53", "udp", "dns", "decoded")
	r.ObserveDatagram(pcapio.CaptureDomain{}, 0, layers.IPProtocolUDP, net.ParseIP("10.0.0.2"), net.ParseIP("10.0.0.9"), 1002, 53, 60, base.Add(time.Second))
	r.ObserveDatagram(pcapio.CaptureDomain{}, 0, layers.IPProtocolUDP, net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.9"), 1001, 53, 60, base.Add(2*time.Second))
	r.ObserveDatagram(pcapio.CaptureDomain{}, 0, layers.IPProtocolUDP, net.ParseIP("10.0.0.3"), net.ParseIP("10.0.0.9"), 1003, 53, 60, base.Add(3*time.Second))
	require.Len(t, records, 1)
	require.Equal(t, "resource-limit", records[0].CloseReason)
	require.Equal(t, "10.0.0.2", records[0].SrcIP)
	r.Close()
	require.Len(t, records, 3)
	require.Equal(t, "dns", records[1].ApplicationProtocol)
	require.Equal(t, "ctx-canceled", records[1].CloseReason)
	require.Equal(t, "ctx-canceled", records[2].CloseReason)
}

func TestRecorderReplayIdleAndLateTimestamp(t *testing.T) {
	var records []*FlowRecord
	r := NewRecorder(RecorderOptions{
		Replay: true,
		Limits: FlowRecordLimits{IdleTimeout: time.Second},
		Handlers: []func(*FlowRecord){func(rec *FlowRecord) {
			owned := *rec
			records = append(records, &owned)
		}},
	})
	base := time.Unix(1000, 0)
	r.ObserveDatagram(pcapio.CaptureDomain{}, 0, layers.IPProtocolUDP, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), 1000, 53, 60, base)
	// A regressed timestamp must neither rewind nor expire the flow.
	r.ObserveDatagram(pcapio.CaptureDomain{}, 0, layers.IPProtocolUDP, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), 1000, 53, 60, base.Add(-5*time.Second))
	require.Empty(t, records)
	r.ObserveDatagram(pcapio.CaptureDomain{}, 0, layers.IPProtocolUDP, net.ParseIP("192.0.2.3"), net.ParseIP("192.0.2.2"), 1001, 53, 60, base.Add(2*time.Second))
	require.Len(t, records, 1)
	require.Equal(t, "inactive", records[0].CloseReason)
	require.Equal(t, base.UnixNano(), records[0].LastSeenNs)
	r.Close()
	require.Len(t, records, 2)
}

func TestRecorderLiveTickAndHandlerOwnership(t *testing.T) {
	var first, second *FlowRecord
	r := NewRecorder(RecorderOptions{
		Limits: FlowRecordLimits{IdleTimeout: 20 * time.Millisecond},
		Handlers: []func(*FlowRecord){
			func(rec *FlowRecord) { first = rec; rec.Transport = "edited" },
			func(rec *FlowRecord) { second = rec },
		},
	})
	r.ObserveDatagram(pcapio.CaptureDomain{}, 0, layers.IPProtocolUDP, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), 1000, 53, 60, time.Now())
	deadline := time.Now().Add(time.Second)
	for first == nil && time.Now().Before(deadline) {
		r.Tick()
		if first == nil {
			time.Sleep(5 * time.Millisecond)
		}
	}
	require.NotNil(t, first)
	require.NotSame(t, first, second)
	require.Equal(t, "udp", second.Transport)
	require.Equal(t, "inactive", second.CloseReason)
	r.Close()
}
