package pcaputil

import (
	"encoding/hex"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/reassembly"
)

const tcpFinalACKGrace = reassembly.TCPFinalACKGrace

// Vectors from the Community ID specification baseline (seed 0).
func TestCommunityIDBaseline(t *testing.T) {
	v4a, v4b := netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("5.6.7.8")
	v6a, v6b := netip.MustParseAddr("fe80:1:203:405:607:809:a0b:c0d"), netip.MustParseAddr("fe80:1011:1213:1415:1617:1819:1a1b:1c1d")
	for _, c := range []struct {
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
		{layers.IPProtocolICMPv4, v4b, v4a, 0, 0, "1:crodRHL2FEsHjbv3UkRrfbs4bZ0="},
		{layers.IPProtocolICMPv4, v4a, v4b, 11, 0, "1:f/YiSyWqczrTgfUCZlBUnvHRcPk="},
		{layers.IPProtocolICMPv6, v6a, v6b, 128, 0, "1:0bf7hyMJUwt3fMED7z8LIfRpBeo="},
		{layers.IPProtocolICMPv6, v6b, v6a, 129, 0, "1:0bf7hyMJUwt3fMED7z8LIfRpBeo="},
		{layers.IPProtocolICMPv6, v6a, v6b, 146, 0, "1:fYC8+pz24E+EhANP1EZhpX0Dw10="},
		{layers.IPProtocol(46), v4a, v4b, 0, 0, "1:ikv3kmf89luf73WPz1jOs49S768="},
		{layers.IPProtocol(46), v4b, v4a, 0, 0, "1:ikv3kmf89luf73WPz1jOs49S768="},
	} {
		require.Equal(t, c.want, CommunityID(c.proto, c.src, c.dst, c.sport, c.dport), "%v %v -> %v", c.proto, c.src, c.dst)
	}
}

type recordWire struct {
	t    *testing.T
	a    *PacketAnalyzer
	now  time.Time
	vlan uint16 // tags sent packets when nonzero
}

func (w *recordWire) send(src, dst string, l4 gopacket.SerializableLayer, proto layers.IPProtocol, payload []byte) {
	w.t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: proto, SrcIP: net.ParseIP(src).To4(), DstIP: net.ParseIP(dst).To4()}
	if l, ok := l4.(interface {
		SetNetworkLayerForChecksum(gopacket.NetworkLayer) error
	}); ok {
		require.NoError(w.t, l.SetNetworkLayerForChecksum(ip))
	}
	all := []gopacket.SerializableLayer{eth, ip, l4, gopacket.Payload(payload)}
	if w.vlan != 0 {
		eth.EthernetType = layers.EthernetTypeDot1Q
		all = append([]gopacket.SerializableLayer{eth, &layers.Dot1Q{VLANIdentifier: w.vlan, Type: layers.EthernetTypeIPv4}}, all[1:]...)
	}
	buf := gopacket.NewSerializeBuffer()
	require.NoError(w.t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, all...))
	raw := buf.Bytes()
	w.now = w.now.Add(time.Second)
	require.NoError(w.t, w.a.Feed(raw, gopacket.CaptureInfo{Timestamp: w.now, CaptureLength: len(raw), Length: len(raw)}, layers.LinkTypeEthernet))
}

func (w *recordWire) tcp(src, dst string, sport, dport uint16, seq, ack uint32, flags string, payload string) {
	tcp := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Seq: seq, Ack: ack, Window: 65535}
	for _, f := range flags {
		switch f {
		case 'S':
			tcp.SYN = true
		case 'A':
			tcp.ACK = true
		case 'F':
			tcp.FIN = true
		case 'P':
			tcp.PSH = true
		case 'E':
			tcp.ECE = true
		case 'C':
			tcp.CWR = true
		}
	}
	w.send(src, dst, tcp, layers.IPProtocolTCP, []byte(payload))
}

func (w *recordWire) udp(src, dst string, sport, dport uint16, payload []byte) {
	w.send(src, dst, &layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: layers.UDPPort(dport)}, layers.IPProtocolUDP, payload)
}

func (w *recordWire) icmp(src, dst string, typ uint8) {
	w.send(src, dst, &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(typ, 0), Id: 7, Seq: 1}, layers.IPProtocolICMPv4, []byte("ping"))
}

func recordAnalyzer(t *testing.T, protocols bool, options ...CaptureOption) (*recordWire, *[]*FlowRecord) {
	var records []*FlowRecord
	options = append(options, WithOnFlowRecord(func(r *FlowRecord) { records = append(records, r) }), WithCaptureReplayClock())
	if protocols {
		options = append(options, WithOnProtocolMessage(func(*ProtocolEvent) {}))
	}
	a, err := NewPacketAnalyzer(options...)
	require.NoError(t, err)
	return &recordWire{t: t, a: a, now: time.Unix(1700000000, 0).UTC()}, &records
}

func TestFlowRecordsAcrossTransports(t *testing.T) {
	w, records := recordAnalyzer(t, true)
	const c, s = "192.0.2.10", "198.51.100.20"
	request := "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
	response := "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	w.tcp(c, s, 40000, 80, 100, 0, "S", "")
	w.tcp(s, c, 80, 40000, 500, 101, "SA", "")
	w.tcp(c, s, 40000, 80, 101, 501, "A", "")
	w.tcp(c, s, 40000, 80, 101, 501, "PA", request)
	w.tcp(s, c, 80, 40000, 501, 101+uint32(len(request)), "PA", response)
	w.tcp(c, s, 40000, 80, 101+uint32(len(request)), 501+uint32(len(response)), "FA", "")
	w.tcp(s, c, 80, 40000, 501+uint32(len(response)), 102+uint32(len(request)), "FA", "")
	query, err := hex.DecodeString("123401000001000000000000076578616d706c6503636f6d0000010001")
	require.NoError(t, err)
	w.udp(c, s, 53000, 53, query)
	w.icmp(c, s, 8)
	w.icmp(s, c, 0)
	require.NoError(t, w.a.Close())

	require.Len(t, *records, 3)
	tcp := (*records)[0]
	require.Equal(t, "tcp", tcp.Transport)
	require.Equal(t, "fin", tcp.CloseReason)
	require.Equal(t, "http", tcp.ApplicationProtocol)
	require.Equal(t, [5]any{c, s, uint16(40000), uint16(80), uint16(0)}, [5]any{tcp.SrcIP, tcp.DstIP, tcp.SrcPort, tcp.DstPort, tcp.VLAN})
	require.Equal(t, [2]uint64{4, 3}, tcp.Packets)
	require.Equal(t, [2]uint64{4*40 + uint64(len(request)), 3*40 + uint64(len(response))}, tcp.Bytes)
	require.Equal(t, [2]uint8{0x1b, 0x1b}, tcp.TCPFlags) // FIN|SYN|PSH|ACK
	require.Equal(t, w.now.Add(-9*time.Second).UnixNano(), tcp.FirstSeenNs)
	require.Equal(t, w.now.Add(-3*time.Second).UnixNano(), tcp.LastSeenNs)
	require.Equal(t, CommunityID(layers.IPProtocolTCP, netip.MustParseAddr(s), netip.MustParseAddr(c), 80, 40000), tcp.CommunityID)

	udp, icmp := (*records)[1], (*records)[2]
	require.Equal(t, "udp", udp.Transport)
	require.Equal(t, "dns", udp.ApplicationProtocol)
	require.Equal(t, "ctx-canceled", udp.CloseReason)
	require.Equal(t, [2]uint64{1, 0}, udp.Packets)
	require.Equal(t, [2]uint64{uint64(28 + len(query)), 0}, udp.Bytes)
	require.Equal(t, CommunityID(layers.IPProtocolUDP, netip.MustParseAddr(c), netip.MustParseAddr(s), 53000, 53), udp.CommunityID)

	require.Equal(t, "icmp", icmp.Transport)
	require.Equal(t, [4]any{c, s, uint16(8), uint16(0)}, [4]any{icmp.SrcIP, icmp.DstIP, icmp.SrcPort, icmp.DstPort})
	require.Equal(t, [2]uint64{1, 1}, icmp.Packets)
	require.Equal(t, [2]uint64{32, 32}, icmp.Bytes)
	require.Equal(t, CommunityID(layers.IPProtocolICMPv4, netip.MustParseAddr(s), netip.MustParseAddr(c), 0, 0), icmp.CommunityID)
}

func TestFlowRecordsDatagramLimits(t *testing.T) {
	w, records := recordAnalyzer(t, false, WithFlowRecordLimits(FlowRecordLimits{MaxFlows: 2, IdleTimeout: 10 * time.Second}))
	w.udp("10.0.0.1", "10.0.0.9", 1001, 53, []byte("a"))
	w.udp("10.0.0.2", "10.0.0.9", 1002, 53, []byte("b"))
	w.udp("10.0.0.1", "10.0.0.9", 1001, 53, []byte("c")) // refresh the first flow
	w.udp("10.0.0.3", "10.0.0.9", 1003, 53, []byte("d")) // evicts the second
	require.Len(t, *records, 1)
	require.Equal(t, [2]any{"10.0.0.2", "resource-limit"}, [2]any{(*records)[0].SrcIP, (*records)[0].CloseReason})
	w.now = w.now.Add(time.Minute)
	w.udp("10.0.0.9", "10.0.0.1", 53, 1001, []byte("e")) // idle: earlier flows expire first
	require.Len(t, *records, 3)
	require.Equal(t, "inactive", (*records)[1].CloseReason)
	require.Equal(t, "inactive", (*records)[2].CloseReason)
	require.NoError(t, w.a.Close())
	require.Len(t, *records, 4)
	last := (*records)[3]
	require.Equal(t, [3]any{"10.0.0.9", uint16(53), "ctx-canceled"}, [3]any{last.SrcIP, last.SrcPort, last.CloseReason})
}

func TestFlowRecordsWithTCPWorkers(t *testing.T) {
	w, records := recordAnalyzer(t, false, WithTCPReassemblyWorkers(4))
	for i := 0; i < 64; i++ {
		w.tcp("10.1.0.1", "10.2.0.1", uint16(20000+i), 443, 1, 0, "S", "")
		w.tcp("10.2.0.1", "10.1.0.1", 443, uint16(20000+i), 9, 2, "SA", "")
	}
	require.NoError(t, w.a.Close())
	require.Len(t, *records, 64)
	ports := map[uint16]bool{}
	for _, r := range *records {
		require.Equal(t, [5]any{"tcp", "10.1.0.1", [2]uint64{1, 1}, [2]uint8{0x02, 0x12}, "ctx-canceled"}, [5]any{r.Transport, r.SrcIP, r.Packets, r.TCPFlags, r.CloseReason})
		ports[r.SrcPort] = true
	}
	require.Len(t, ports, 64)
}

func TestFlowRecordHandlerOwnership(t *testing.T) {
	var first *FlowRecord
	w, records := recordAnalyzer(t, false, WithOnFlowRecord(func(r *FlowRecord) {
		first = r
		r.Transport = "edited"
	}))
	w.udp("192.0.2.1", "192.0.2.2", 1000, 53, []byte("x"))
	require.NoError(t, w.a.Close())
	require.Len(t, *records, 1)
	require.NotSame(t, first, (*records)[0])
	require.Equal(t, "udp", (*records)[0].Transport)
}

func TestFlowRecordOneWayICMP(t *testing.T) {
	w, records := recordAnalyzer(t, false)
	// Destination unreachable, port unreachable. Equal type and code
	// must not make two opposite one-way errors a request/reply pair.
	for _, pair := range [][2]string{{"192.0.2.1", "192.0.2.2"}, {"192.0.2.2", "192.0.2.1"}} {
		w.send(pair[0], pair[1], &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(3, 3)}, layers.IPProtocolICMPv4, nil)
	}
	require.NoError(t, w.a.Close())
	require.Len(t, *records, 2)
	require.NotEqual(t, (*records)[0].CommunityID, (*records)[1].CommunityID)
}

func TestFlowRecordCallbackPanic(t *testing.T) {
	w, records := recordAnalyzer(t, false, WithOnFlowRecord(func(*FlowRecord) { panic("observer failed") }))
	w.udp("192.0.2.1", "192.0.2.2", 1000, 53, []byte("x"))
	require.ErrorContains(t, w.a.Close(), "observer failed")
	require.Len(t, *records, 1)
}

func TestFlowRecordReplayClock(t *testing.T) {
	w, records := recordAnalyzer(t, false, WithFlowRecordLimits(FlowRecordLimits{IdleTimeout: time.Millisecond}))
	w.udp("192.0.2.1", "192.0.2.2", 1000, 53, []byte("x"))
	last := w.now
	time.Sleep(20 * time.Millisecond)
	w.now = w.now.Add(-2 * time.Second)
	w.udp("192.0.2.1", "192.0.2.2", 1000, 53, []byte("x"))
	require.NoError(t, w.a.Close())
	require.Len(t, *records, 1)
	require.Equal(t, w.now.UnixNano(), (*records)[0].FirstSeenNs)
	require.Equal(t, last.UnixNano(), (*records)[0].LastSeenNs)
	require.Equal(t, "ctx-canceled", (*records)[0].CloseReason)
}

func TestFlowRecordLiveIdle(t *testing.T) {
	for _, workers := range []int{1, 3} {
		records := make(chan *FlowRecord, 2)
		a, err := NewPacketAnalyzer(
			WithTCPReassemblyOptions(TCPReassemblyOptions{Workers: workers, IdleTimeout: 100 * time.Millisecond}),
			WithFlowRecordLimits(FlowRecordLimits{IdleTimeout: 150 * time.Millisecond}),
			WithOnFlowRecord(func(r *FlowRecord) { records <- r }))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, a.Close()) })
		w := recordWire{t: t, a: a, now: time.Unix(1700000000, 0)}
		w.udp("192.0.2.1", "192.0.2.2", 1000, 53, []byte("x"))
		select {
		case r := <-records:
			require.Equal(t, "inactive", r.CloseReason)
			require.Equal(t, w.now.UnixNano(), r.LastSeenNs)
		case <-time.After(3 * time.Second):
			t.Fatalf("workers=%d: idle UDP flow was not delivered", workers)
		}
	}
}

// closeTCP opens and closes 40000->80 with a FIN from each side.
func (w *recordWire) closeTCP(c, s string) {
	w.tcp(c, s, 40000, 80, 100, 0, "S", "")
	w.tcp(s, c, 80, 40000, 500, 101, "SA", "")
	w.tcp(c, s, 40000, 80, 101, 501, "A", "")
	w.tcp(c, s, 40000, 80, 101, 501, "FA", "")
	w.tcp(s, c, 80, 40000, 501, 102, "FA", "")
}

func TestFlowRecordsCountFinalACK(t *testing.T) {
	const c, s = "192.0.2.10", "198.51.100.20"
	w, records := recordAnalyzer(t, true)
	w.closeTCP(c, s)
	require.Empty(t, *records, "a FIN record waits for the final ACK")
	w.tcp(c, s, 40000, 80, 102, 502, "A", "")
	require.Len(t, *records, 1)
	r := (*records)[0]
	require.Equal(t, "fin", r.CloseReason)
	require.Equal(t, [2]uint64{4, 2}, r.Packets)
	require.Equal(t, w.now.UnixNano(), r.LastSeenNs)
	w.tcp(s, c, 80, 40000, 502, 102, "A", "") // late: not counted again
	require.NoError(t, w.a.Close())
	require.Len(t, *records, 1)

	// Without a final ACK, the record leaves once the capture clock passes
	// the grace period, here on an unrelated TCP packet.
	w, records = recordAnalyzer(t, true)
	w.closeTCP(c, s)
	last := w.now
	w.now = last.Add(tcpFinalACKGrace/2 - time.Second) // send adds a second
	w.tcp(c, s, 41000, 80, 7, 0, "S", "")
	require.Empty(t, *records)
	w.tcp(c, s, 41000, 80, 7, 0, "S", "") // tcpFinalACKGrace/2 later
	require.Len(t, *records, 1)
	require.Equal(t, [3]any{"fin", [2]uint64{3, 2}, last.UnixNano()}, [3]any{(*records)[0].CloseReason, (*records)[0].Packets, (*records)[0].LastSeenNs})
	require.NoError(t, w.a.Close())
	require.Len(t, *records, 2)

	// On live capture the expiry ticker, or the worker flush loop, delivers
	// it without further packets.
	for _, workers := range []int{1, 2} {
		var mu sync.Mutex
		var live []*FlowRecord
		a, err := NewPacketAnalyzer(WithTCPReassemblyWorkers(workers), WithOnProtocolMessage(func(*ProtocolEvent) {}), WithOnFlowRecord(func(r *FlowRecord) { mu.Lock(); live = append(live, r); mu.Unlock() }))
		require.NoError(t, err)
		w = &recordWire{t: t, a: a, now: time.Now().Add(-10 * time.Second)}
		w.closeTCP(c, s)
		require.Eventually(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(live) == 1 }, 5*time.Second, 50*time.Millisecond, "workers=%d", workers)
		require.NoError(t, a.Close())
		mu.Lock()
		require.Len(t, live, 1)
		require.Equal(t, [2]any{"fin", [2]uint64{3, 2}}, [2]any{live[0].CloseReason, live[0].Packets})
		mu.Unlock()
	}

	// Close delivers lingering records with reason fin.
	w, records = recordAnalyzer(t, false, WithTCPReassemblyWorkers(2))
	w.closeTCP(c, s)
	require.NoError(t, w.a.Close())
	require.Len(t, *records, 1)
	require.Equal(t, [2]any{"fin", [2]uint64{3, 2}}, [2]any{(*records)[0].CloseReason, (*records)[0].Packets})
}

func TestFlowRecordsTCPVLAN(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		var options []CaptureOption
		if fallback {
			options = append(options, WithEveryPacket(func(gopacket.Packet) {})) // decodes through gopacket
		}
		w, records := recordAnalyzer(t, true, options...)
		w.vlan = 42
		w.closeTCP("192.0.2.10", "198.51.100.20")
		w.udp("192.0.2.10", "198.51.100.20", 53000, 53, []byte("x"))
		require.NoError(t, w.a.Close())
		require.Len(t, *records, 2)
		for _, r := range *records {
			require.Equal(t, uint16(42), r.VLAN, "fallback=%v %s", fallback, r.Transport)
		}
	}
}

func TestPacketAnalyzerActiveFlows(t *testing.T) {
	const c, s = "192.0.2.10", "198.51.100.20"
	for _, workers := range []int{1, 3} {
		w, _ := recordAnalyzer(t, true, WithTCPReassemblyWorkers(workers))
		drain := func() {
			if workers > 1 {
				w.a.pool.SynchronizeProtocolContext()
			}
		}
		require.Zero(t, w.a.ActiveFlows())
		for i := 0; i < 5; i++ {
			w.tcp(c, s, uint16(30000+i), 443, 1, 0, "S", "")
		}
		w.udp(c, s, 53000, 53, []byte("x"))
		w.icmp(c, s, 8)
		drain()
		require.Equal(t, 7, w.a.ActiveFlows())
		w.closeTCP(c, s)
		drain()
		require.Equal(t, 7, w.a.ActiveFlows(), "a FIN-closed flow is no longer active")
		require.NoError(t, w.a.Close())
		require.Zero(t, w.a.ActiveFlows())
	}
	// Without flow records only TCP is tracked.
	a, err := NewPacketAnalyzer(WithOnProtocolMessage(func(*ProtocolEvent) {}), WithCaptureReplayClock())
	require.NoError(t, err)
	w := &recordWire{t: t, a: a, now: time.Unix(1700000000, 0).UTC()}
	w.tcp(c, s, 30000, 443, 1, 0, "S", "")
	w.udp(c, s, 53000, 53, []byte("x"))
	require.Equal(t, 1, a.ActiveFlows())
	require.NoError(t, a.Close())
}

// On live capture the expiry ticker closes quiet datagram flows without
// further packets, next to TCP, and ages them on the monotonic clock rather
// than on packet timestamps.
func TestFlowRecordsLiveDatagramExpiry(t *testing.T) {
	const c, s = "192.0.2.10", "198.51.100.20"
	for _, workers := range []int{1, 3} {
		var mu sync.Mutex
		var records []*FlowRecord
		a, err := NewPacketAnalyzer(
			WithTCPReassemblyOptions(TCPReassemblyOptions{Workers: workers, IdleTimeout: 400 * time.Millisecond, AllowIncomplete: true}),
			WithFlowRecordLimits(FlowRecordLimits{IdleTimeout: 300 * time.Millisecond}),
			WithOnProtocolMessage(func(*ProtocolEvent) {}),
			WithOnFlowRecord(func(r *FlowRecord) { mu.Lock(); records = append(records, r); mu.Unlock() }))
		require.NoError(t, err)
		// Packet timestamps far from the wall clock, stepping by an hour.
		w := &recordWire{t: t, a: a, now: time.Unix(1700000000, 0).UTC()}
		w.tcp(c, s, 40000, 443, 1, 0, "S", "")
		w.udp(c, s, 53000, 53, []byte("x"))
		udpSeen := w.now.UnixNano()
		w.now = w.now.Add(time.Hour)
		w.icmp(c, s, 8)
		require.Equal(t, 3, a.ActiveFlows(), "a packet clock step closes nothing")

		// A flow leaves ActiveFlows just before its record is delivered.
		require.Eventually(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(records) == 3 }, 5*time.Second, 20*time.Millisecond, "workers=%d", workers)
		require.Zero(t, a.ActiveFlows())
		mu.Lock()
		got := map[string]*FlowRecord{}
		for _, r := range records {
			got[r.Transport] = r
		}
		mu.Unlock()
		for _, transport := range []string{"tcp", "udp", "icmp"} {
			require.Equal(t, "inactive", got[transport].CloseReason, "workers=%d %s", workers, transport)
		}
		require.Equal(t, udpSeen, got["udp"].LastSeenNs, "records keep capture time")
		require.NoError(t, a.Close())
		require.Len(t, records, 3)
	}

	// Replay ages flows on packet timestamps only: no wall-clock expiry.
	w, records := recordAnalyzer(t, false, WithFlowRecordLimits(FlowRecordLimits{IdleTimeout: time.Millisecond}))
	w.udp(c, s, 53000, 53, []byte("x"))
	time.Sleep(50 * time.Millisecond)
	require.Equal(t, 1, w.a.ActiveFlows())
	require.Empty(t, *records)
	require.NoError(t, w.a.Close())
	require.Equal(t, "ctx-canceled", (*records)[0].CloseReason)
}

func TestFlowRecordFinalACKBoundary(t *testing.T) {
	const c, s = "192.0.2.10", "198.51.100.20"
	t.Run("ACK after deadline", func(t *testing.T) {
		w, records := recordAnalyzer(t, true)
		defer w.a.Close()
		w.closeTCP(c, s)
		last := w.now
		w.now = last.Add(4 * time.Second)
		w.tcp(c, s, 40000, 80, 102, 502, "A", "")
		require.Len(t, *records, 1)
		require.Equal(t, last.UnixNano(), (*records)[0].LastSeenNs)
		require.Equal(t, [2]uint64{3, 2}, (*records)[0].Packets)
	})
	t.Run("duplicate and stale ACKs", func(t *testing.T) {
		w, records := recordAnalyzer(t, true)
		defer w.a.Close()
		w.closeTCP(c, s)
		// send advances one second. Space these packets 100 ms apart.
		w.now = w.now.Add(-900 * time.Millisecond)
		w.tcp(s, c, 80, 40000, 501, 102, "A", "")
		require.Empty(t, *records)
		w.now = w.now.Add(-900 * time.Millisecond)
		w.tcp(c, s, 40000, 80, 102, 501, "A", "")
		require.Empty(t, *records)
		w.now = w.now.Add(-900 * time.Millisecond)
		w.tcp(c, s, 40000, 80, 102, 502, "A", "")
		require.Len(t, *records, 1)
		require.Equal(t, [2]uint64{5, 3}, (*records)[0].Packets)
		require.Equal(t, w.now.UnixNano(), (*records)[0].LastSeenNs)
	})
	for _, flags := range []string{"A", "AE", "AC", "PA"} {
		t.Run("ACK flags "+flags, func(t *testing.T) {
			w, records := recordAnalyzer(t, true)
			defer w.a.Close()
			w.closeTCP(c, s)
			// recordWire.send adds a second. Stay inside the grace period.
			w.now = w.now.Add(10*time.Millisecond - time.Second)
			w.tcp(c, s, 40000, 80, 102, 502, flags, "")
			require.Len(t, *records, 1)
			require.Equal(t, [2]uint64{4, 2}, (*records)[0].Packets)
			require.Equal(t, w.now.UnixNano(), (*records)[0].LastSeenNs)
		})
	}
	t.Run("client FIN last", func(t *testing.T) {
		w, records := recordAnalyzer(t, true)
		defer w.a.Close()
		w.tcp(c, s, 40000, 80, 100, 0, "S", "")
		w.tcp(s, c, 80, 40000, 500, 101, "SA", "")
		w.tcp(c, s, 40000, 80, 101, 501, "A", "")
		w.tcp(s, c, 80, 40000, 501, 101, "FA", "")
		w.tcp(c, s, 40000, 80, 101, 502, "FA", "")
		require.Empty(t, *records)
		w.tcp(s, c, 80, 40000, 502, 102, "A", "")
		require.Len(t, *records, 1)
		require.Equal(t, [2]uint64{3, 3}, (*records)[0].Packets)
	})
}

func TestFlowRecordL2TPVLAN(t *testing.T) {
	w, records := recordAnalyzer(t, true)
	feed := func(raw []byte) {
		w.now = w.now.Add(time.Second)
		raw = n14AuditVLAN(raw, 42)
		require.NoError(t, w.a.Feed(raw, gopacket.CaptureInfo{Timestamp: w.now, CaptureLength: len(raw), Length: len(raw)}, layers.LinkTypeEthernet))
	}
	for i, control := range l2tp3TestSetup(false, 100, 200, 300, 400, nil, nil, 0) {
		feed(l2tp3TestCarrier(t, control, false, []int{0, 1, 0, 0, 1, 0}[i], i == 0))
	}
	inner := l2tp3TestEthernet(t, nil, layers.IPProtocolTCP, "198.51.100.1", "198.51.100.2", 41000, 1883, true)
	data := append(l2tp3TestData(false, 400, nil, 0)[:8], n14AuditVLAN(inner, 99)...)
	feed(l2tp3TestCarrier(t, data, false, 0, false))
	require.NoError(t, w.a.Close())
	for _, r := range *records {
		if r.Transport == "tcp" {
			require.Equal(t, uint16(42), r.VLAN)
			return
		}
	}
	t.Fatal("missing pseudowire TCP flow")
}
