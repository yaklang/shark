package suricata_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"

	shark "github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"
	"github.com/yaklang/shark/suricata"
)

func testTCPPacket(t testing.TB, srcIP, dstIP string, srcPort, dstPort uint16, seq, ack uint32, flags string, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       []byte{0, 1, 2, 3, 4, 5},
		DstMAC:       []byte{6, 7, 8, 9, 10, 11},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version: 4, IHL: 5, TTL: 64, Id: 1,
		SrcIP: []byte{}, DstIP: []byte{},
		Protocol: layers.IPProtocolTCP,
	}
	ip.SrcIP = netParseIP(t, srcIP)
	ip.DstIP = netParseIP(t, dstIP)
	tcp := &layers.TCP{SrcPort: layers.TCPPort(srcPort), DstPort: layers.TCPPort(dstPort), Seq: seq, Ack: ack, Window: 65535}
	for _, flag := range strings.Split(flags, ",") {
		switch flag {
		case "syn":
			tcp.SYN = true
		case "ack":
			tcp.ACK = true
		case "psh":
			tcp.PSH = true
		case "fin":
			tcp.FIN = true
		case "rst":
			tcp.RST = true
		}
	}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(payload)))
	return append([]byte(nil), buf.Bytes()...)
}

func netParseIP(t testing.TB, s string) []byte {
	t.Helper()
	switch s {
	case "192.168.1.10":
		return []byte{192, 168, 1, 10}
	case "192.168.1.20":
		return []byte{192, 168, 1, 20}
	default:
		panic("unexpected ip " + s)
	}
}

func buildHTTPPcap(t testing.TB, requests []string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	base := time.Unix(1701000000, 0)
	write := func(ts time.Time, src, dst string, sp, dp uint16, seq, ack uint32, flags string, payload []byte) {
		raw := testTCPPacket(t, src, dst, sp, dp, seq, ack, flags, payload)
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{
			Timestamp: ts, CaptureLength: len(raw), Length: len(raw),
		}, raw))
	}
	const (
		client = "192.168.1.10"
		server = "192.168.1.20"
		cp     = 40000
		sp     = 80
	)
	clientSeq := uint32(1000)
	serverSeq := uint32(5000)
	write(base, client, server, cp, sp, clientSeq, 0, "syn", nil)
	write(base.Add(time.Millisecond), server, client, sp, cp, serverSeq, clientSeq+1, "syn,ack", nil)
	write(base.Add(2*time.Millisecond), client, server, cp, sp, clientSeq+1, serverSeq+1, "ack", nil)
	clientSeq++
	serverSeq++
	for i, req := range requests {
		at := base.Add(time.Duration(3+i*2) * time.Millisecond)
		write(at, client, server, cp, sp, clientSeq, serverSeq, "ack,psh", []byte(req))
		clientSeq += uint32(len(req))
		resp := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
		write(at.Add(time.Millisecond), server, client, sp, cp, serverSeq, clientSeq, "ack,psh", []byte(resp))
		serverSeq += uint32(len(resp))
	}
	write(base.Add(time.Second), client, server, cp, sp, clientSeq, serverSeq, "fin,ack", nil)
	return buf.Bytes()
}

func TestValidateRulesCustomConfigAndConcurrentCompile(t *testing.T) {
	raw := `
alert tcp $HOME_NET $CUSTOM_PORT -> $EXTERNAL_NET any (msg:"custom"; content:"OK"; sid:1001; rev:2;)
alert http any any -> any any (msg:"unsupported"; rpc:foo; sid:1002; rev:1;)
alert dns any any -> any any (msg:"bad rule"; content:"x"; sid:;)
`
	cfg := suricata.Config{
		HomeNet:     "[10.10.0.0/16]",
		ExternalNet: "!$HOME_NET",
		AddressVars: map[string]string{"CUSTOM_NET": "10.10.1.0/24"},
		PortVars:    map[string]string{"CUSTOM_PORT": "8443"},
	}
	metas, issues, err := suricata.ValidateRules(raw, cfg)
	require.NoError(t, err)
	require.Len(t, metas, 1)
	require.Equal(t, 1001, metas[0].SID)
	require.Equal(t, "$HOME_NET", metas[0].SourceAddr)
	require.Equal(t, "$CUSTOM_PORT", metas[0].SourcePort)
	require.Equal(t, "$EXTERNAL_NET", metas[0].DestAddr)
	require.NotEmpty(t, issues)
	seenStages := map[string]bool{}
	for _, issue := range issues {
		seenStages[issue.Stage] = true
	}
	require.True(t, seenStages["validate"])
	require.True(t, seenStages["parse"])

	strictCfg := cfg
	strictCfg.Strict = true
	_, issues, err = suricata.ValidateRules(raw, strictCfg)
	require.Error(t, err)
	require.NotEmpty(t, issues)

	// Concurrent different Config compilations must be race-free.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := suricata.Config{
				HomeNet:     fmt.Sprintf("[10.%d.0.0/16]", i),
				ExternalNet: "!$HOME_NET",
				PortVars:    map[string]string{"CUSTOM_PORT": fmt.Sprintf("%d", 8000+i)},
				AddressVars: map[string]string{"CUSTOM_NET": fmt.Sprintf("10.%d.1.0/24", i)},
			}
			rs, iss, err := suricata.CompileRuleset(`alert tcp $HOME_NET any -> $EXTERNAL_NET $CUSTOM_PORT (msg:"c"; content:"xyz"; sid:1; rev:1;)`, c)
			require.NoError(t, err)
			require.Empty(t, iss)
			require.NotNil(t, rs)
			require.Len(t, rs.Rules(), 1)
			require.NoError(t, rs.Close())
		}(i)
	}
	wg.Wait()
}

func TestValidatePcaputilCorpusRules(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "pcaputil", "suricata-test.rules"))
	require.NoError(t, err)
	metas, issues, err := suricata.ValidateRules(string(data), suricata.Config{})
	require.NoError(t, err)
	require.NotEmpty(t, metas)
	// Existing corpus rules should be valid under the stateful engine.
	require.Empty(t, issues, "unexpected validation issues: %+v", issues)
}

func TestSinglePassAnalyzeAndScanCoexist(t *testing.T) {
	pcapData := buildHTTPPcap(t, []string{"GET /dual-test HTTP/1.1\r\nHost: example.com\r\n\r\n"})
	rs, issues, err := suricata.CompileRuleset(`alert http any any -> any any (msg:"dual output hit"; flow:established,to_server; http.uri; content:"/dual-test"; sid:4200001; rev:1;)`, suricata.Config{PreserveProtocolParser: true})
	require.NoError(t, err)
	require.Empty(t, issues)
	defer rs.Close()

	var alertsMu sync.Mutex
	var alerts []*suricata.Alert
	eng, err := suricata.NewEngine(rs, suricata.WithOnAlert(func(a *suricata.Alert) {
		alertsMu.Lock()
		alerts = append(alerts, a)
		alertsMu.Unlock()
	}))
	require.NoError(t, err)
	defer eng.Close()

	var events int
	stats, err := shark.Analyze(context.Background(), bytes.NewReader(pcapData), func(ev *shark.Event) error {
		if ev.Protocol == "http" {
			events++
		}
		return nil
	}, eng.CaptureOption())
	require.NoError(t, err)
	require.Greater(t, stats.Messages, uint64(0))
	require.Greater(t, events, 0, "external Analyze callback must still receive events")
	alertsMu.Lock()
	require.NotEmpty(t, alerts, "Suricata observer must receive alerts in the same pass")
	for _, a := range alerts {
		require.Equal(t, 4200001, a.SID)
		require.Equal(t, "dual output hit", a.Message)
		require.Equal(t, "http", a.AppProto)
		require.NotEmpty(t, a.View)
		if len(a.PacketRefs) > 0 {
			a.PacketRefs[0].Number = 999999
		}
	}
	alertsMu.Unlock()

	// Scan uses callback-scoped pooled views; the observer must not retain them.
	var scanned int
	eng2, err := suricata.NewEngine(rs, suricata.WithOnAlert(func(*suricata.Alert) {}))
	require.NoError(t, err)
	defer eng2.Close()
	_, err = shark.Scan(context.Background(), bytes.NewReader(pcapData), func(v shark.View) error {
		scanned++
		if v.Protocol() == "http" {
			_, _ = v.Fields()
		}
		return nil
	}, eng2.CaptureOption())
	require.NoError(t, err)
	require.Greater(t, scanned, 0)
}

func TestPreserveProtocolParserControlsStandaloneCaptureParser(t *testing.T) {
	pcapData := buildHTTPPcap(t, []string{"GET /preserve-http HTTP/1.1\r\nHost: example.com\r\n\r\n"})
	ruleRaw := `alert http any any -> any any (msg:"preserve hit"; flow:established,to_server; http.uri; content:"/preserve-http"; sid:4600001; rev:1;)`

	for _, preserve := range []bool{false, true} {
		rs, issues, err := suricata.CompileRuleset(ruleRaw, suricata.Config{PreserveProtocolParser: preserve})
		require.NoError(t, err)
		require.Empty(t, issues)
		var alerts atomic.Int64
		eng, err := suricata.NewEngine(rs, suricata.WithOnAlert(func(a *suricata.Alert) {
			if a.SID == 4600001 {
				alerts.Add(1)
			}
		}))
		require.NoError(t, err)
		err = pcaputil.ReplayPcap(bytes.NewReader(pcapData), pcaputil.WithContext(context.Background()), eng.CaptureOption())
		require.NoError(t, err)
		require.Greater(t, alerts.Load(), int64(0), "stream rule must match regardless of preserve flag")
		stats := eng.Stats()
		if preserve {
			require.Greater(t, stats.Transactions, uint64(0), "preserve mode must feed L7 protocol events even without external OnEvent")
			require.True(t, stats.PrefilterEnabled)
		} else {
			require.Zero(t, stats.Transactions, "preserve=false must not force full binParser without an external subscriber")
		}
		require.NoError(t, eng.Close())
		require.NoError(t, rs.Close())
		err = pcaputil.ReplayPcap(bytes.NewReader(pcapData), pcaputil.WithContext(context.Background()), eng.CaptureOption())
		require.Error(t, err, "closed engine must reject capture binding")
	}
}

func TestRuntimeInheritanceAndDisablePrefilter(t *testing.T) {
	pcapData := buildHTTPPcap(t, []string{"GET /runtime HTTP/1.1\r\nHost: example.com\r\n\r\n"})
	rs, issues, err := suricata.CompileRuleset(`alert http any any -> any any (msg:"runtime hit"; flow:established,to_server; http.uri; content:"/runtime"; sid:4700001; rev:1;)`, suricata.Config{
		PreserveProtocolParser: true,
		MaxStreamBytes:         1 << 20,
		MaxPendingFlows:        64,
		UDPIdleTimeout:         time.Second,
	})
	require.NoError(t, err)
	require.Empty(t, issues)
	var alerts atomic.Int64
	eng, err := suricata.NewEngine(rs, suricata.WithOnAlert(func(*suricata.Alert) { alerts.Add(1) }), suricata.WithDisablePrefilter(true))
	require.NoError(t, err)
	err = pcaputil.ReplayPcap(bytes.NewReader(pcapData), pcaputil.WithContext(context.Background()), eng.CaptureOption())
	require.NoError(t, err)
	require.Greater(t, alerts.Load(), int64(0))
	stats := eng.Stats()
	require.False(t, stats.PrefilterEnabled)
	require.Greater(t, stats.Transactions, uint64(0), "inherited PreserveProtocolParser must remain active")
	require.NoError(t, eng.Close())
	require.NoError(t, rs.Close())
}

func TestEngineReloadPreservesActiveFlowState(t *testing.T) {
	rawV1 := `alert http any any -> any any (msg:"stage1 setter"; flow:established,to_server; http.uri; content:"/stage1"; flowbits:set,stage1; noalert; sid:4300001; rev:1;)`
	rawV2 := `alert http any any -> any any (msg:"stage1 consumer"; flow:established,to_server; flowbits:isset,stage1; http.uri; content:"/stage2"; sid:4300002; rev:1;)`
	rs1, issues, err := suricata.CompileRuleset(rawV1, suricata.Config{PreserveProtocolParser: true})
	require.NoError(t, err)
	require.Empty(t, issues)
	rs2, issues, err := suricata.CompileRuleset(rawV2, suricata.Config{PreserveProtocolParser: true})
	require.NoError(t, err)
	require.Empty(t, issues)

	var alertsMu sync.Mutex
	var alerts []*suricata.Alert
	eng, err := suricata.NewEngine(rs1, suricata.WithOnAlert(func(a *suricata.Alert) {
		alertsMu.Lock()
		alerts = append(alerts, a)
		alertsMu.Unlock()
	}))
	require.NoError(t, err)
	defer eng.Close()

	analyzer, err := pcaputil.NewPacketAnalyzer(eng.CaptureOption())
	require.NoError(t, err)
	base := time.Unix(1702000000, 0)
	feed := func(at time.Time, src, dst string, sp, dp uint16, seq, ack uint32, flags string, payload []byte) {
		raw := testTCPPacket(t, src, dst, sp, dp, seq, ack, flags, payload)
		require.NoError(t, analyzer.Feed(raw, gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}, layers.LinkTypeEthernet))
	}
	const client, server = "192.168.1.10", "192.168.1.20"
	clientSeq, serverSeq := uint32(100), uint32(900)
	feed(base, client, server, 41000, 80, clientSeq, 0, "syn", nil)
	feed(base.Add(time.Millisecond), server, client, 80, 41000, serverSeq, clientSeq+1, "syn,ack", nil)
	feed(base.Add(2*time.Millisecond), client, server, 41000, 80, clientSeq+1, serverSeq+1, "ack", nil)
	req1 := []byte("GET /stage1 HTTP/1.1\r\nHost: example.com\r\n\r\n")
	feed(base.Add(3*time.Millisecond), client, server, 41000, 80, clientSeq+1, serverSeq+1, "ack,psh", req1)
	clientSeq += 1 + uint32(len(req1))

	require.Eventually(t, func() bool {
		return eng.Stats().Suppressed >= 1
	}, 2*time.Second, 5*time.Millisecond, "v1 flowbits rule must process first request")

	require.NoError(t, eng.Reload(rs2))
	require.NoError(t, rs1.Close())

	req2 := []byte("GET /stage2 HTTP/1.1\r\nHost: example.com\r\n\r\n")
	feed(base.Add(5*time.Millisecond), client, server, 41000, 80, clientSeq, serverSeq+1, "ack,psh", req2)
	require.Eventually(t, func() bool {
		alertsMu.Lock()
		defer alertsMu.Unlock()
		return len(alerts) >= 1
	}, 2*time.Second, 5*time.Millisecond, "v2 ruleset must fire on preserved flowbit")
	alertsMu.Lock()
	require.Equal(t, 4300002, alerts[0].SID)
	alertsMu.Unlock()
	require.NoError(t, analyzer.Close())
	require.NoError(t, rs2.Close())
}

func TestCaptureAttachmentProtection(t *testing.T) {
	rs, _, err := suricata.CompileRuleset(`alert tcp any any -> any any (msg:"x"; content:"x"; sid:4400001; rev:1;)`, suricata.Config{})
	require.NoError(t, err)
	defer rs.Close()
	eng, err := suricata.NewEngine(rs)
	require.NoError(t, err)

	a1, err := pcaputil.NewPacketAnalyzer(eng.CaptureOption())
	require.NoError(t, err)
	_, err = pcaputil.NewPacketAnalyzer(eng.CaptureOption())
	require.Error(t, err)
	require.Contains(t, err.Error(), "already attached")
	require.NoError(t, a1.Close())
	// Reusable after the active capture ends.
	a2, err := pcaputil.NewPacketAnalyzer(eng.CaptureOption())
	require.NoError(t, err)
	require.NoError(t, a2.Close())
	require.NoError(t, eng.Close())
	_, err = pcaputil.NewPacketAnalyzer(eng.CaptureOption())
	require.Error(t, err)
}

func TestConcurrentFeedReloadAndClose(t *testing.T) {
	rsList := make([]*suricata.CompiledRuleset, 0, 4)
	for i := 0; i < 4; i++ {
		rs, _, err := suricata.CompileRuleset(fmt.Sprintf(`alert http any any -> any any (msg:"v%d"; flow:established,to_server; http.uri; content:"/stage"; sid:%d; rev:1;)`, i, 4500000+i), suricata.Config{PreserveProtocolParser: true})
		require.NoError(t, err)
		rsList = append(rsList, rs)
	}
	defer func() {
		for _, rs := range rsList {
			_ = rs.Close()
		}
	}()
	var alertCount atomic.Uint64
	eng, err := suricata.NewEngine(rsList[0], suricata.WithOnAlert(func(*suricata.Alert) {
		alertCount.Add(1)
	}))
	require.NoError(t, err)
	analyzer, err := pcaputil.NewPacketAnalyzer(eng.CaptureOption())
	require.NoError(t, err)
	base := time.Unix(1703000000, 0)
	feed := func(at time.Time, src, dst string, sp, dp uint16, seq, ack uint32, flags string, payload []byte) {
		raw := testTCPPacket(t, src, dst, sp, dp, seq, ack, flags, payload)
		require.NoError(t, analyzer.Feed(raw, gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}, layers.LinkTypeEthernet))
	}
	const client, server = "192.168.1.10", "192.168.1.20"
	clientSeq, serverSeq := uint32(100), uint32(900)
	feed(base, client, server, 42000, 80, clientSeq, 0, "syn", nil)
	feed(base.Add(time.Millisecond), server, client, 80, 42000, serverSeq, clientSeq+1, "syn,ack", nil)
	feed(base.Add(2*time.Millisecond), client, server, 42000, 80, clientSeq+1, serverSeq+1, "ack", nil)
	clientSeq++
	serverSeq++

	stop := make(chan struct{})
	var feedWG sync.WaitGroup
	feedWG.Add(1)
	go func() {
		defer feedWG.Done()
		seq := clientSeq
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				req := []byte(fmt.Sprintf("GET /stage HTTP/1.1\r\nHost: x\r\nX-N: %d\r\n\r\n", i))
				feed(base.Add(time.Duration(3+i)*time.Millisecond), client, server, 42000, 80, seq, serverSeq, "ack,psh", req)
				seq += uint32(len(req))
				if i >= 400 {
					return
				}
			}
		}
	}()
	for i := 0; i < 120; i++ {
		if err := eng.Reload(rsList[(i+1)%len(rsList)]); err != nil {
			t.Errorf("reload: %v", err)
		}
	}
	_ = eng.Close()
	close(stop)
	feedWG.Wait()
	_ = analyzer.Close()
	_ = alertCount.Load()
}
