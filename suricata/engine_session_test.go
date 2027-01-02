package suricata_test

import (
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
	shark "github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"
	"github.com/yaklang/shark/suricata"
)

func TestEngineSessionOptionObservesL7Messages(t *testing.T) {
	rs, issues, err := suricata.CompileRuleset(`alert http any any -> any any (msg:"session hit"; flow:established,to_server; http.uri; content:"/session-test"; sid:4900001; rev:1;)`, suricata.Config{PreserveProtocolParser: true})
	require.NoError(t, err)
	require.Empty(t, issues)
	defer rs.Close()
	var alerts []*suricata.Alert
	eng, err := suricata.NewEngine(rs, suricata.WithOnAlert(func(a *suricata.Alert) { alerts = append(alerts, a) }))
	require.NoError(t, err)
	defer eng.Close()
	session, err := shark.NewSession("tcp", 45000, 80, pcaputil.DefaultParserBudget(), eng.SessionOption())
	require.NoError(t, err)
	res := session.Feed(0, time.Now(), []byte("GET /session-test HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	require.Nil(t, res.Err)
	_ = session.Close("eof")
	require.NotEmpty(t, alerts)
	require.Equal(t, 4900001, alerts[0].SID)
	require.Equal(t, "session hit", alerts[0].Message)
	require.Equal(t, "http", alerts[0].AppProto)
}

func TestEngineSessionOptionIsolatesConcurrentSessions(t *testing.T) {
	rules := `
alert http any any -> any any (msg:"s1"; flow:established,to_server; http.uri; content:"/step1"; flowbits:set,step1; noalert; sid:4900010; rev:1;)
alert http any any -> any any (msg:"s2"; flow:established,to_server; flowbits:isset,step1; http.uri; content:"/step2"; sid:4900011; rev:1;)
`
	rs, issues, err := suricata.CompileRuleset(rules, suricata.Config{PreserveProtocolParser: true})
	require.NoError(t, err)
	require.Empty(t, issues)
	defer rs.Close()
	var alerts []*suricata.Alert
	eng, err := suricata.NewEngine(rs, suricata.WithOnAlert(func(a *suricata.Alert) { alerts = append(alerts, a) }))
	require.NoError(t, err)
	defer eng.Close()

	opt := eng.SessionOption()
	sA, err := shark.NewSession("tcp", 45001, 80, pcaputil.DefaultParserBudget(), opt)
	require.NoError(t, err)
	sB, err := shark.NewSession("tcp", 45002, 80, pcaputil.DefaultParserBudget(), opt)
	require.NoError(t, err)

	// Session A sets step1; Session B must NOT inherit Session A's flowbit.
	require.Nil(t, sA.Feed(0, time.Now(), []byte("GET /step1 HTTP/1.1\r\nHost: a\r\n\r\n")).Err)
	require.Nil(t, sB.Feed(0, time.Now(), []byte("GET /step2 HTTP/1.1\r\nHost: b\r\n\r\n")).Err)
	require.Empty(t, alerts, "flowbit from session A must not leak into session B")

	// Session A continues to /step2 and fires.
	require.Nil(t, sA.Feed(0, time.Now(), []byte("GET /step2 HTTP/1.1\r\nHost: a\r\n\r\n")).Err)
	require.Len(t, alerts, 1)
	require.Equal(t, 4900011, alerts[0].SID)
	_ = sA.Close("eof")
	_ = sB.Close("eof")
}

func TestEngineMatchPacketReturnsOwnedAlerts(t *testing.T) {
	rs, issues, err := suricata.CompileRuleset(`alert tcp any any -> any any (msg:"packet hit"; content:"HELLO"; sid:4900002; rev:1;)`, suricata.Config{})
	require.NoError(t, err)
	require.Empty(t, issues)
	defer rs.Close()
	eng, err := suricata.NewEngine(rs)
	require.NoError(t, err)
	defer eng.Close()
	raw := testTCPPacket(t, "192.168.1.10", "192.168.1.20", 40000, 80, 100, 1, "ack,psh", []byte("HELLO"))
	pkt := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
	alerts := eng.MatchPacket(pkt)
	require.Len(t, alerts, 1)
	require.Equal(t, 4900002, alerts[0].SID)
	require.Equal(t, "packet hit", alerts[0].Message)
	require.Equal(t, "tcp", alerts[0].Protocol)
}
