package shark_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/internal/trafficfixture"
	"github.com/yaklang/shark/pcaputil"
)

// Field contract for the protocols a full-traffic product logs. Downstream
// schemas map these exact paths, so each test pins the path, the Go type and
// the value observed in a real capture. Rename a path only together with
// every consumer. TLS fingerprints are Wireshark 4.6.11 values.

const (
	contractRedline = "testdata/enterprise-traffic-analysis/redline-infostealer-2023-07/capture.pcap"
	contractHosts   = "testdata/enterprise-traffic-analysis/host-user-identification/Wireshark-tutorial-identifying-hosts-and-users-1-of-5.pcap"
	contractPsexec  = "testdata/enterprise-traffic-analysis/lateral-movement-psexec/capture.pcapng"
	contractSession = "pcaputil/testdata/protocol-sessions/"
	contractNDPI    = "bin-parser/testdata/protocol-corpus/captures/ndpi/"
)

func contractEvents(t *testing.T, fixture, protocol string, options ...shark.CaptureOption) []*shark.Event {
	t.Helper()
	raw, err := trafficfixture.ReadFile(fixture)
	require.NoError(t, err)
	var events []*shark.Event
	_, err = shark.Analyze(context.Background(), bytes.NewReader(raw), func(e *shark.Event) error {
		if e.Protocol == protocol {
			events = append(events, e)
		}
		return nil
	}, options...)
	require.NoError(t, err)
	require.NotEmpty(t, events, "%s has no %s events", fixture, protocol)
	return events
}

func contractFind(t *testing.T, events []*shark.Event, match func(*shark.Event) bool) *shark.Event {
	t.Helper()
	for _, e := range events {
		if e.Status == "decoded" && match(e) {
			return e
		}
	}
	require.FailNow(t, "no decoded event matches")
	return nil
}

// contractAt returns the value at path and requires its exact Go type.
func contractAt[T any](t *testing.T, root any, path ...string) T {
	t.Helper()
	v := root
	for i, key := range path {
		m, ok := v.(map[string]any)
		require.True(t, ok, "%s: %T is not a map", strings.Join(path[:i], "."), v)
		v, ok = m[key]
		require.True(t, ok, "missing %s", strings.Join(path[:i+1], "."))
	}
	out, ok := v.(T)
	require.True(t, ok, "%s: got %T", strings.Join(path, "."), v)
	return out
}

func contractHas(root any, path ...string) bool {
	v := root
	for _, key := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return false
		}
		if v, ok = m[key]; !ok {
			return false
		}
	}
	return true
}

func TestCoreContractHTTP(t *testing.T) {
	events := contractEvents(t, contractRedline, "http")
	req := contractFind(t, events, func(e *shark.Event) bool { return contractHas(e.Fields, "Message", "HTTP Request") })
	line := contractAt[map[string]any](t, req.Fields, "Message", "HTTP Request", "FirstLine")
	require.Equal(t, "GET", contractAt[string](t, line, "Method"))
	require.Equal(t, "/?status=start&av=Windows%20Defender", contractAt[string](t, line, "Path"))
	require.Equal(t, "HTTP/1.1", contractAt[string](t, line, "Version"))
	headers := contractAt[[]any](t, req.Fields, "Message", "HTTP Request", "Headers")
	require.Contains(t, headers, "Host: 623start.site")
	require.Contains(t, headers, "User-Agent: Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.19041.3031")

	resp := contractFind(t, events, func(e *shark.Event) bool {
		return e.FlowID == req.FlowID && contractHas(e.Fields, "Message", "HTTP Response")
	})
	line = contractAt[map[string]any](t, resp.Fields, "Message", "HTTP Response", "FirstLine")
	require.Equal(t, "200", contractAt[string](t, line, "Status"))
	require.Equal(t, "OK", contractAt[string](t, line, "Message"))
	require.Equal(t, "HTTP/1.1", contractAt[string](t, line, "Version"))
	require.Contains(t, contractAt[[]any](t, resp.Fields, "Message", "HTTP Response", "Headers"), "Content-Type: text/html; charset=UTF-8")
}

func TestCoreContractTLS(t *testing.T) {
	hello := func(events []*shark.Event, sni string) *shark.Event {
		return contractFind(t, events, func(e *shark.Event) bool { return e.Fields["SNI"] == sni && contractHas(e.Fields, "JA4") })
	}
	events := contractEvents(t, contractRedline, "tls")
	client := hello(events, "api.msn.com")
	require.Equal(t, "37f463bf4616ecd445d4a1937da06e19", contractAt[string](t, client.Fields, "JA3"))
	require.True(t, strings.HasPrefix(contractAt[string](t, client.Fields, "JA3 String"), "771,49196-49195-"))
	require.Equal(t, "t12d190700_d83cc789557e_2dae41c691ec", contractAt[string](t, client.Fields, "JA4"))
	require.NotContains(t, client.Fields, "Offered ALPN", "no ALPN extension")
	require.Equal(t, uint16(0x303), contractAt[uint16](t, client.Fields, "Record Version"))
	require.Equal(t, uint8(22), contractAt[uint8](t, client.Fields, "Record Type"))
	messages := contractAt[[]map[string]any](t, client.Fields, "Handshake Messages")
	require.Equal(t, uint8(1), contractAt[uint8](t, messages[0], "Type"))

	server := contractFind(t, events, func(e *shark.Event) bool { return e.FlowID == client.FlowID && contractHas(e.Fields, "JA3S") })
	require.Equal(t, "1ae6020839f37465cc81f5f37480fd1e", contractAt[string](t, server.Fields, "JA3S"))
	require.Equal(t, uint16(0x303), contractAt[uint16](t, server.Fields, "Negotiated Version"))
	require.Equal(t, uint16(0xc030), contractAt[uint16](t, server.Fields, "Cipher Suite"))
	require.Equal(t, "api.msn.com", contractAt[string](t, server.Fields, "SNI"))

	// Safari offering TLS 1.3 with GREASE values.
	client = hello(contractEvents(t, contractHosts, "tls"), "apps.mzstatic.com")
	require.Equal(t, "773906b0efdefa24a7f2b8eb6985bf37", client.Fields["JA3"])
	require.Equal(t, "t13d2014h2_a09f3c656075_14788d8d241b", client.Fields["JA4"])
	// Offered ALPN matches TShark 4.4.19 tls.handshake.extensions_alpn_str.
	require.Equal(t, []string{"h2", "http/1.1"}, contractAt[[]string](t, client.Fields, "Offered ALPN"))
}

func TestCoreContractTLSScanView(t *testing.T) {
	raw, err := trafficfixture.ReadFile(contractRedline)
	require.NoError(t, err)
	var ja4 []string
	_, err = shark.Scan(context.Background(), bytes.NewReader(raw), func(v shark.View) error {
		if v.Protocol() != "tls" {
			return nil
		}
		fields, err := v.Fields()
		if err != nil {
			return err
		}
		if s, ok := fields["JA4"].(string); ok {
			ja4 = append(ja4, s)
		}
		return nil
	})
	require.NoError(t, err)
	require.Contains(t, ja4, "t12d190700_d83cc789557e_2dae41c691ec")
}

func TestCoreContractQUICJA4(t *testing.T) {
	keys, err := trafficfixture.ReadFile(contractSession + "m2b-quic.keys")
	require.NoError(t, err)
	secrets, err := pcaputil.ParseTLSKeyLog(string(keys))
	require.NoError(t, err)
	events := contractEvents(t, contractSession+"m2b-quic-native.pcap", "quic", pcaputil.WithTLSSecrets(secrets))
	// Decrypted QUIC handshakes are projected into Session, not Fields.
	client := contractFind(t, events, func(e *shark.Event) bool { return contractHas(e.Session, "JA4") })
	require.Equal(t, "q13d0107h3_0f2cb44170f4_1cecd519fee8", contractAt[string](t, client.Session, "JA4"))
	require.Equal(t, "fba031624cba821977f6958075edb4fa", contractAt[string](t, client.Session, "JA3"))
	server := contractFind(t, events, func(e *shark.Event) bool { return contractHas(e.Session, "JA3S") })
	require.Equal(t, "f4febc55ea12b31ae17cfb7e614afda8", contractAt[string](t, server.Session, "JA3S"))
}

// Without TLS secrets, QUIC Initial packets still expose the ClientHello and
// ServerHello. Expected values are TShark 4.4.19 output for the same captures.
func TestCoreContractQUICInitial(t *testing.T) {
	raw, err := trafficfixture.ReadFile("testdata/quic-initial/tshark-hellos.json")
	require.NoError(t, err)
	var expected struct {
		Captures map[string]struct {
			ClientHellos []struct {
				ClientRandom string   `json:"client_random"`
				SNI          string   `json:"sni"`
				ALPN         []string `json:"alpn"`
				JA4          string   `json:"ja4"`
				JA3          string   `json:"ja3"`
			} `json:"client_hellos"`
			ServerHellos []struct {
				ClientPort int    `json:"client_port"`
				JA3S       string `json:"ja3s"`
			} `json:"server_hellos"`
		} `json:"captures"`
	}
	require.NoError(t, json.Unmarshal(raw, &expected))
	require.Len(t, expected.Captures, 3)
	for name, want := range expected.Captures {
		t.Run(name, func(t *testing.T) {
			events := contractEvents(t, "testdata/quic-initial/"+name, "quic")
			clients := map[string]*shark.Event{}
			servers := map[string]string{}
			for _, e := range events {
				if contractHas(e.Session, "JA4") {
					clients[contractAt[string](t, e.Session, "Client Random")] = e
				}
				if contractHas(e.Session, "JA3S") {
					port := e.Destination[strings.LastIndexByte(e.Destination, ':')+1:]
					servers[port] = contractAt[string](t, e.Session, "JA3S")
				}
			}
			require.Len(t, clients, len(want.ClientHellos))
			for _, hello := range want.ClientHellos {
				e := clients[hello.ClientRandom]
				require.NotNil(t, e, hello.ClientRandom)
				require.Equal(t, "decoded", e.Status)
				require.Equal(t, hello.SNI, contractAt[string](t, e.Session, "SNI"))
				require.Equal(t, hello.ALPN, contractAt[[]string](t, e.Session, "Offered ALPN"))
				require.Equal(t, hello.JA4, contractAt[string](t, e.Session, "JA4"))
				require.Equal(t, hello.JA3, contractAt[string](t, e.Session, "JA3"))
			}
			require.Len(t, servers, len(want.ServerHellos))
			for _, hello := range want.ServerHellos {
				require.Equal(t, hello.JA3S, servers[fmt.Sprint(hello.ClientPort)])
			}
		})
	}

	// RFC 9000 6.2: a Version Negotiation without the attempted version ends
	// that attempt; the client's v1 restart is a separate connection.
	events := contractEvents(t, "testdata/quic-initial/quic-go-handshakes.pcap", "quic")
	vn := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Packet Name"] == "Version Negotiation" })
	require.True(t, contractAt[bool](t, vn.Session, "Attempt Abandoned"))
	versions := contractAt[[]uint32](t, vn.Session, "Supported Versions")
	require.Contains(t, versions, uint32(1))
	require.NotContains(t, versions, uint32(0x6b3343cf))
	restart := contractFind(t, events, func(e *shark.Event) bool {
		return e.Session["SNI"] == "vn.omniel.test" && e.Session["Version"] == uint32(1) && contractHas(e.Session, "JA3S")
	})
	require.NotEqual(t, vn.FlowID, restart.FlowID)
	retry := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Retry Integrity Verified"] == true })
	server := contractFind(t, events, func(e *shark.Event) bool { return e.FlowID == retry.FlowID && contractHas(e.Session, "JA3S") })
	require.Equal(t, "omniel.test", contractAt[string](t, server.Session, "SNI"))
}

func TestCoreContractDNS(t *testing.T) {
	events := contractEvents(t, contractRedline, "dns")
	query := contractFind(t, events, func(e *shark.Event) bool { return e.Fields["Response"] == false })
	require.Equal(t, uint16(4794), contractAt[uint16](t, query.Fields, "ID"))
	questions := contractAt[[]map[string]any](t, query.Fields, "Questions")
	require.Equal(t, "_ldap._tcp.dc._msdcs.coolweathercoat.com", contractAt[string](t, questions[0], "Name"))
	require.Equal(t, uint16(33), contractAt[uint16](t, questions[0], "Type"))

	answer := contractFind(t, events, func(e *shark.Event) bool { return e.Fields["ID"] == uint16(20817) && e.Fields["Response"] == true })
	require.Equal(t, uint16(0), contractAt[uint16](t, answer.Fields, "RCODE"))
	answers := contractAt[[]map[string]any](t, answer.Fields, "Answers")
	require.Equal(t, "win-s3wt6lgqfvx.coolweathercoat.com", contractAt[string](t, answers[0], "Name"))
	require.Equal(t, uint16(1), contractAt[uint16](t, answers[0], "Type"))
	require.Equal(t, "10.7.10.9", contractAt[string](t, answers[0], "Address"))
}

func TestCoreContractSMB2(t *testing.T) {
	events := contractEvents(t, contractPsexec, "smb2")
	packet := func(name string, response bool) *shark.Event {
		return contractFind(t, events, func(e *shark.Event) bool {
			return e.Fields["Packet Name"] == name && e.Fields["Response"] == response
		})
	}
	tree := packet("TREE_CONNECT", false)
	require.Equal(t, uint16(3), contractAt[uint16](t, tree.Fields, "Command"))
	require.Equal(t, `\\172.16.66.36\ADMIN$`, contractAt[string](t, tree.Fields, "Path"))
	require.Equal(t, uint64(1103910278266965), contractAt[uint64](t, tree.Fields, "Session ID"))
	require.Equal(t, uint64(3), contractAt[uint64](t, tree.Fields, "Message ID"))
	require.Equal(t, "share.connect", contractAt[string](t, tree.Fields, "Operation"))

	treeResp := packet("TREE_CONNECT", true)
	require.Equal(t, "STATUS_SUCCESS", contractAt[string](t, treeResp.Fields, "Status Name"))
	require.Equal(t, uint32(0), contractAt[uint32](t, treeResp.Fields, "Status"))
	require.Equal(t, uint32(1), contractAt[uint32](t, treeResp.Fields, "Tree ID"))

	create := packet("CREATE", false)
	require.Equal(t, "PSEXESVC.exe", contractAt[string](t, create.Fields, "File Name"))
	require.Equal(t, uint32(1), contractAt[uint32](t, create.Fields, "Tree ID"))
	require.Equal(t, "overwrite-if", contractAt[string](t, create.Fields, "Create Disposition Name"))
	require.Contains(t, contractAt[[]string](t, create.Fields, "Access Intent"), "write-data")

	negotiate := packet("NEGOTIATE", true)
	require.Equal(t, uint16(0x311), contractAt[uint16](t, negotiate.Fields, "Dialect"))
	require.Equal(t, "3.1.1", contractAt[string](t, negotiate.Fields, "Version Name"))
	require.Equal(t, uint16(0x311), contractAt[uint16](t, tree.Fields, "Connection Dialect"))
}

func TestCoreContractNTLM(t *testing.T) {
	events := contractEvents(t, contractPsexec, "smb2")
	auth := contractFind(t, events, func(e *shark.Event) bool {
		return contractHas(e.Fields, "Authentication", "Mechanism", "User Name")
	})
	mechanism := contractAt[map[string]any](t, auth.Fields, "Authentication", "Mechanism")
	require.Equal(t, "NTLMSSP", contractAt[string](t, mechanism, "Protocol"))
	require.Equal(t, "AUTHENTICATE", contractAt[string](t, mechanism, "Message Name"))
	require.Equal(t, uint32(3), contractAt[uint32](t, mechanism, "Message Type"))
	require.Equal(t, "backdoor", contractAt[string](t, mechanism, "User Name"))
	require.Equal(t, "3B", contractAt[string](t, mechanism, "Domain"))
	require.Equal(t, "02694W-WIN10", contractAt[string](t, mechanism, "Workstation"))

	challenge := contractFind(t, events, func(e *shark.Event) bool {
		return contractHas(e.Fields, "Authentication", "Mechanism", "Server Challenge")
	})
	require.Equal(t, "CHALLENGE", contractAt[string](t, challenge.Fields, "Authentication", "Mechanism", "Message Name"))
	require.Len(t, contractAt[string](t, challenge.Fields, "Authentication", "Mechanism", "Server Challenge"), 16)
}

func TestCoreContractKerberos(t *testing.T) {
	events := contractEvents(t, contractRedline, "kerberos")
	summary := func(e *shark.Event) map[string]any {
		m, _ := e.Metadata.(map[string]any)
		s, _ := m["Semantic Summary"].(map[string]any)
		return s
	}
	asreq := summary(contractFind(t, events, func(e *shark.Event) bool { return summary(e)["Message Name"] == "AS-REQ" }))
	require.Equal(t, int64(10), contractAt[int64](t, asreq, "Message Type"))
	require.Equal(t, "coolweathercoat.com", contractAt[string](t, asreq, "Realm"))
	require.Equal(t, "desktop-9pea63h$", contractAt[string](t, asreq, "Client Principal"))
	require.Equal(t, "krbtgt/coolweathercoat.com", contractAt[string](t, asreq, "Server Principal"))
	require.Equal(t, []int64{18, 17, 23, 24, -135, 3}, contractAt[[]int64](t, asreq, "Requested Encryption Types"))

	krbErr := summary(contractFind(t, events, func(e *shark.Event) bool { return summary(e)["Message Name"] == "KRB-ERROR" }))
	require.Equal(t, int64(25), contractAt[int64](t, krbErr, "Error Code"))
	require.Equal(t, "coolweathercoat.com", contractAt[string](t, krbErr, "Realm"))

	tgsrep := summary(contractFind(t, events, func(e *shark.Event) bool { return summary(e)["Message Name"] == "TGS-REP" }))
	require.Equal(t, "COOLWEATHERCOAT.COM", contractAt[string](t, tgsrep, "Client Realm"))
	require.NotEmpty(t, contractAt[string](t, tgsrep, "Ticket Server"))

	for _, e := range events {
		require.Equal(t, "decoded", e.Status, "%s: %s", e.Summary, e.Error)
	}
}

func TestCoreContractLDAP(t *testing.T) {
	events := contractEvents(t, contractRedline, "ldap")
	search := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Message Name"] == "SearchRequest" })
	require.Equal(t, uint64(2), contractAt[uint64](t, search.Session, "Message ID"))
	require.Equal(t, "(objectclass=*)", contractAt[string](t, search.Session, "Filter String"))
	request := contractAt[map[string]any](t, search.Fields, "LDAPMessage", "SearchRequest")
	require.Equal(t, "", contractAt[string](t, request, "Base Object Encoding", "Base Object"))
	require.Equal(t, uint32(0), contractAt[uint32](t, request, "Scope Encoding", "Scope"))
	require.Equal(t, "objectclass", contractAt[string](t, request, "Present Attribute Encoding", "Present Attribute"))
	require.Len(t, contractAt[[]any](t, request, "Attributes Encoding", "Attributes"), 15)

	done := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Message Name"] == "SearchResultDone" })
	require.Equal(t, uint64(0), contractAt[uint64](t, done.Session, "Result Code"))
	require.Equal(t, uint32(1), contractAt[uint32](t, done.Session, "Entries Returned"))

	bind := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Message Name"] == "BindRequest" })
	require.Equal(t, "GSS-SPNEGO", contractAt[string](t, bind.Session, "SASL Mechanism"))
	require.Equal(t, uint32(3), contractAt[uint32](t, bind.Fields, "LDAPMessage", "BindRequest", "Version Encoding", "Version"))
	bound := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Message Name"] == "BindResponse" })
	require.Equal(t, uint64(0), contractAt[uint64](t, bound.Session, "Result Code"))

	// CLDAP domain controller locator: Filter is the decoded tree.
	ping := contractFind(t, contractEvents(t, contractRedline, "cldap"), func(e *shark.Event) bool { return contractHas(e.Session, "Filter String") })
	require.True(t, strings.HasPrefix(contractAt[string](t, ping.Session, "Filter String"), "(&(DnsDomain=coolweathercoat.com"))
	require.IsType(t, map[string]any{}, ping.Session["Filter"])
}

func TestCoreContractSSH(t *testing.T) {
	events := contractEvents(t, contractNDPI+"ndpi-ssh.pcap", "ssh")
	id := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Packet Name"] == "identification" })
	require.Equal(t, "SSH-2.0-OpenSSH_5.3", contractAt[string](t, id.Fields, "Identification"))
	require.Equal(t, "2.0", contractAt[string](t, id.Fields, "Version"))

	kex := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Packet Name"] == "KEXINIT" })
	require.Equal(t, uint8(20), contractAt[uint8](t, kex.Session, "Message Number"))
	require.Equal(t, "SSH-2.0-OpenSSH_5.6", contractAt[string](t, kex.Session, "Identification"))
	require.True(t, strings.HasPrefix(contractAt[string](t, kex.Session, "Kex Algorithms"), "diffie-hellman-group-exchange-sha256,"))
	payload := contractAt[map[string]any](t, kex.Fields, "Payload")
	for _, key := range []string{"Kex Algorithms", "Host Key Algorithms", "Encryption C2S", "Encryption S2C", "MAC C2S", "MAC S2C", "Compression C2S", "Compression S2C"} {
		require.NotEmpty(t, contractAt[string](t, payload, key), key)
	}

	// HASSH of the client KEXINIT, HASSHServer of the server's. Ports 58395
	// and 58496 match TShark 4.4.19 ssh.kex.hassh/hasshserver; TShark does
	// not dissect the 1240 handshake; its values come from an independent
	// parse of the raw KEXINIT payloads.
	hassh := map[string]string{}
	for _, e := range events {
		for _, key := range []string{"HASSH", "HASSHServer"} {
			if contractHas(e.Session, key) {
				hassh[e.Source+" "+key] = contractAt[string](t, e.Session, key)
				require.Equal(t, hassh[e.Source+" "+key], fmt.Sprintf("%x", md5.Sum([]byte(contractAt[string](t, e.Session, key+" String")))))
			}
		}
	}
	require.Equal(t, map[string]string{
		"172.16.238.1:58395 HASSH":      "21b457a327ce7a2d4fce5ef2c42400bd",
		"172.16.238.168:22 HASSHServer": "b1c6c0d56317555b85c7005a3de29325",
		"127.0.0.1:58496 HASSH":         "c11b200866cf918393e62ea25d851d90",
		"127.0.0.1:8000 HASSHServer":    "ca6dd86b2d9a44e4a3f1a55c53e6b0fa",
		"177.225.151.243:1240 HASSH":    "94d49941162efe05e0c8e3126b963e4e",
		"147.83.42.187:22 HASSHServer":  "ce3c327f37ea2ec21f317fbc3fd1ea43",
	}, hassh)
}

func TestCoreContractMySQL(t *testing.T) {
	events := contractEvents(t, contractSession+"m2b-database-native.pcap", "mysql")
	greeting := contractFind(t, events, func(e *shark.Event) bool { return e.Entry == "MySQLGreetingFields" })
	require.Equal(t, "11.4.13-MariaDB", contractAt[string](t, greeting.Fields, "Classic Packet", "Server Version"))
	require.Equal(t, "greeting", contractAt[string](t, greeting.Session, "Phase"))

	login := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Phase"] == "handshake" })
	require.Equal(t, []byte("m2"), contractAt[[]byte](t, login.Fields, "Classic Packet", "User Name"))
	require.Equal(t, []byte("m2"), contractAt[[]byte](t, login.Fields, "Classic Packet", "Database Name"))

	query := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Command"] == "COM_QUERY" })
	require.Equal(t, []byte("SET NAMES 'utf8mb4' COLLATE 'utf8mb4_0900_ai_ci'"), contractAt[[]byte](t, query.Fields, "Classic Packet", "Query Bytes"))

	prepare := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Command"] == "COM_STMT_PREPARE" })
	require.Equal(t, "SELECT CAST(? AS SIGNED) AS n, ? AS txt, ? AS nullable, CAST(? AS DATE) AS day", contractAt[string](t, prepare.Session, "SQL"))

	failure := contractFind(t, contractEvents(t, contractSession+"mysql-classic.pcap", "mysql"), func(e *shark.Event) bool {
		return contractHas(e.Fields, "Classic Packet", "Error Code")
	})
	require.Equal(t, uint16(1064), contractAt[uint16](t, failure.Fields, "Classic Packet", "Error Code"))
	require.Equal(t, "42000", contractAt[string](t, failure.Fields, "Classic Packet", "SQL State"))
	require.Equal(t, []byte("syntax error"), contractAt[[]byte](t, failure.Fields, "Classic Packet", "Error Message"))
}

func TestCoreContractPostgreSQL(t *testing.T) {
	events := contractEvents(t, contractSession+"m2b-database-native.pcap", "postgresql")
	startup := contractFind(t, events, func(e *shark.Event) bool { return e.Entry == "PostgreSQLStartupFields" })
	require.Equal(t, uint32(196608), contractAt[uint32](t, startup.Fields, "Protocol Code"))
	params := contractAt[[]any](t, startup.Fields, "Parameters")
	require.Equal(t, []byte("user"), contractAt[[]byte](t, params[0], "Parameter Name"))
	require.Equal(t, []byte("m2"), contractAt[[]byte](t, params[0], "Parameter Value"))

	query := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Message Name"] == "Query" })
	require.Equal(t, "Q", contractAt[string](t, query.Session, "Type Code"))
	require.Equal(t, []byte("SET client_encoding TO 'UTF8'"), contractAt[[]byte](t, query.Fields, "Message", "Query Bytes"))

	parse := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Message Name"] == "Parse" })
	require.Equal(t, []byte("SELECT n, txt, $1::integer AS parameter FROM m2 ORDER BY n"), contractAt[[]byte](t, parse.Fields, "Message", "Query Bytes"))
	require.Equal(t, "_pg3_0", contractAt[string](t, parse.Session, "Statement"))

	// Authentication answers select their own layouts; queries follow.
	auth := contractEvents(t, contractNDPI+"ndpi-postgresql.pcap", "postgresql")
	contractFind(t, auth, func(e *shark.Event) bool { return e.Entry == "PostgreSQLPasswordFields" })
	contractFind(t, auth, func(e *shark.Event) bool { return e.Entry == "PostgreSQLSASLInitialFields" })
	contractFind(t, auth, func(e *shark.Event) bool { return e.Entry == "PostgreSQLSASLSCRAMResponseFields" })
	after := contractFind(t, auth, func(e *shark.Event) bool { return e.Session["Message Name"] == "Parse" })
	require.Equal(t, []byte("select * from mailboxes"), contractAt[[]byte](t, after.Fields, "Message", "Query Bytes"))
	for _, e := range auth {
		require.NotEqual(t, "malformed", e.Status, "%s: %s", e.Summary, e.Error)
	}

	failure := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Message Name"] == "ErrorResponse" })
	fields := contractAt[[]any](t, failure.Fields, "Message", "Message Fields")
	require.Equal(t, uint8('S'), contractAt[uint8](t, fields[0], "Field Code"))
	require.Equal(t, []byte("ERROR"), contractAt[[]byte](t, fields[0], "Field Value"))
}

func TestCoreContractModbus(t *testing.T) {
	events := contractEvents(t, contractNDPI+"ndpi-modbus.pcap", "modbus")
	request := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Role"] == "request" })
	require.Equal(t, 209, contractAt[int](t, request.Session, "Transaction ID"))
	require.Equal(t, 1, contractAt[int](t, request.Session, "Unit ID"))
	require.Equal(t, 3, contractAt[int](t, request.Session, "Function Code"))
	require.Equal(t, "Read Holding Registers", contractAt[string](t, request.Session, "Packet Name"))

	response := contractFind(t, events, func(e *shark.Event) bool {
		return e.Session["Role"] == "response" && e.Session["Transaction ID"] == 209
	})
	require.Equal(t, "Read Holding Registers", contractAt[string](t, response.Session, "In Reply To"))

	require.Equal(t, 1, contractAt[int](t, request.Session, "Address"))
	require.Equal(t, 1, contractAt[int](t, request.Session, "Quantity"))
	require.Equal(t, 2, contractAt[int](t, response.Session, "Byte Count"))
	require.Equal(t, []int{0}, contractAt[[]int](t, response.Session, "Register Values"))

	lab := contractEvents(t, "bin-parser/testdata/winlab5013/captures/ics-01-modbus.pcapng", "modbus")
	read := contractFind(t, lab, func(e *shark.Event) bool { return e.Session["Function Code"] == 3 && e.Session["Role"] == "response" })
	require.Equal(t, []int{0x1234, 7}, contractAt[[]int](t, read.Session, "Register Values"))
	write := contractFind(t, lab, func(e *shark.Event) bool { return e.Session["Function Code"] == 6 && e.Session["Role"] == "request" })
	require.Equal(t, 100, contractAt[int](t, write.Session, "Address"))
	require.Equal(t, 42, contractAt[int](t, write.Session, "Value"))
	exception := contractFind(t, lab, func(e *shark.Event) bool { return e.Session["Exception"] == true })
	require.Equal(t, 131, contractAt[int](t, exception.Session, "Function Code"))
	require.Equal(t, 2, contractAt[int](t, exception.Session, "Exception Code"))
}

func TestCoreContractS7comm(t *testing.T) {
	events := contractEvents(t, contractNDPI+"ndpi-s7comm.pcap", "s7comm")
	cr := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Packet Name"] == "Connection Request" })
	require.Equal(t, uint8(0xe0), contractAt[uint8](t, cr.Session, "COTP Type"))

	setup := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Function"] == uint8(0xf0) })
	require.Equal(t, uint8(1), contractAt[uint8](t, setup.Session, "ROSCTR"))
	require.Equal(t, uint16(960), contractAt[uint16](t, setup.Session, "PDU Length"))

	read := contractFind(t, events, func(e *shark.Event) bool {
		return e.Session["Function"] == uint8(4) && e.Session["ROSCTR"] == uint8(1)
	})
	items := contractAt[[]map[string]any](t, read.Session, "Items")
	require.NotEmpty(t, items)
	require.Contains(t, items[0], "Area")
	require.Contains(t, items[0], "DB")
	ack := contractFind(t, events, func(e *shark.Event) bool {
		return e.Session["Function"] == uint8(4) && e.Session["ROSCTR"] == uint8(3)
	})
	require.Equal(t, true, ack.Session["Matched"])
	require.NotEmpty(t, contractAt[[]map[string]any](t, ack.Session, "Data Items"))
}

func TestCoreContractDNP3(t *testing.T) {
	events := contractEvents(t, contractNDPI+"ndpi-dnp3.pcap", "dnp3")
	unsolicited := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Function"] == "UNSOLICITED" })
	require.Equal(t, 4, contractAt[int](t, unsolicited.Session, "Source"))
	require.Equal(t, 3, contractAt[int](t, unsolicited.Session, "Destination"))
	require.Equal(t, 16, contractAt[int](t, unsolicited.Session, "IIN1"))
	require.Equal(t, true, contractAt[bool](t, unsolicited.Session, "Unsolicited"))

	response := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Function"] == "RESPONSE" })
	require.Equal(t, "WRITE", contractAt[string](t, response.Session, "In Reply To"))
}

func TestCoreContractIEC104(t *testing.T) {
	events := contractEvents(t, contractNDPI+"ndpi-iec104.pcap", "iec104")
	s := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Format"] == "S" })
	require.Equal(t, uint16(23713), contractAt[uint16](t, s.Session, "Receive Sequence"))

	i := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Format"] == "I" })
	require.Equal(t, "M_ME_TF_1", contractAt[string](t, i.Session, "Packet Name"))
	asdu := contractAt[map[string]any](t, i.Session, "ASDU")
	require.Equal(t, uint8(36), contractAt[uint8](t, asdu, "Type ID"))
	require.Equal(t, uint8(3), contractAt[uint8](t, asdu, "Cause"))
	require.Equal(t, uint16(10516), contractAt[uint16](t, asdu, "Common Address"))
	objects := contractAt[[]map[string]any](t, asdu, "Objects")
	require.Equal(t, uint32(176843), contractAt[uint32](t, objects[0], "Address"))
	require.Equal(t, float32(0.16875), contractAt[float32](t, objects[0], "Value"))

	u := contractFind(t, contractEvents(t, contractSession+"iec104-startdt-interrogation.pcap", "iec104"), func(e *shark.Event) bool {
		return e.Session["Format"] == "U"
	})
	require.Equal(t, "STARTDT act", contractAt[string](t, u.Session, "Function"))
}

// ICS device identity. Values are TShark 4.4.19 answers on the same frames.
const contractICS = "testdata/ics-asset/"

func TestCoreContractS7commSZL(t *testing.T) {
	events := contractEvents(t, contractNDPI+"ndpi-s7comm.pcap", "s7comm")
	request := contractFind(t, events, func(e *shark.Event) bool {
		return e.Session["Userdata Type"] == "request" && e.Session["SZL ID"] == uint16(0x0011)
	})
	require.Equal(t, "Read SZL", contractAt[string](t, request.Session, "Userdata Service"))
	require.Equal(t, uint8(4), contractAt[uint8](t, request.Session, "Function Group"))
	require.Equal(t, uint8(1), contractAt[uint8](t, request.Session, "Subfunction"))
	require.Equal(t, uint16(0), contractAt[uint16](t, request.Session, "SZL Index"))

	// s7comm.szl.xy11.0001.*: MlfB, BGTyp, and Ausbg/Ausbe 0x5603/0x0207 of index 7.
	module := contractFind(t, events, func(e *shark.Event) bool { return contractHas(e.Session, "Order Number") })
	require.Equal(t, "response", contractAt[string](t, module.Session, "Userdata Type"))
	require.Equal(t, uint16(0x0011), contractAt[uint16](t, module.Session, "SZL ID"))
	require.Equal(t, uint16(4), contractAt[uint16](t, module.Session, "SZL Record Count"))
	require.Equal(t, "6ES7 315-2EH14-0AB0", contractAt[string](t, module.Session, "Order Number"))
	require.Equal(t, "6ES7 315-2EH14-0AB0", contractAt[string](t, module.Session, "Hardware Order Number"))
	require.Equal(t, uint16(0x00c0), contractAt[uint16](t, module.Session, "Module Type ID"))
	require.Equal(t, "V3.2.7", contractAt[string](t, module.Session, "Firmware Version"))

	// SZL 0x001C spans two userdata PDUs with data unit reference 213.
	component := contractFind(t, events, func(e *shark.Event) bool { return contractHas(e.Session, "PLC Name") })
	require.Equal(t, true, contractAt[bool](t, component.Session, "SZL Reassembled"))
	require.Equal(t, uint8(213), contractAt[uint8](t, component.Session, "Data Unit Reference"))
	require.Equal(t, uint16(10), contractAt[uint16](t, component.Session, "SZL Record Count"))
	require.Equal(t, "S7300/ET200M station_1", contractAt[string](t, component.Session, "PLC Name"))
	require.Equal(t, "PLC_1", contractAt[string](t, component.Session, "Module Name"))
	require.Equal(t, "", contractAt[string](t, component.Session, "Plant Identification"))
	require.Equal(t, "Original Siemens Equipment", contractAt[string](t, component.Session, "Copyright"))
	require.Equal(t, "S C-B1U393142011", contractAt[string](t, component.Session, "Serial Number"))
	require.Equal(t, "CPU 315-2 PN/DP", contractAt[string](t, component.Session, "Module Type Name"))
	require.Equal(t, "MMC 4A1AC019", contractAt[string](t, component.Session, "Memory Card Serial Number"))
	require.Equal(t, uint16(0x002a), contractAt[uint16](t, component.Session, "Manufacturer ID"))
	require.Equal(t, uint16(0xf600), contractAt[uint16](t, component.Session, "Profile ID"))
	require.Equal(t, uint16(1), contractAt[uint16](t, component.Session, "Profile Specific Type"))

	snap7 := contractFind(t, events, func(e *shark.Event) bool { return e.Session["PLC Name"] == "SNAP7-SERVER" })
	require.Equal(t, "S C-C2UR28922012", contractAt[string](t, snap7.Session, "Serial Number"))
	require.NotContains(t, snap7.Session, "SZL Reassembled")
}

func TestCoreContractModbusDeviceID(t *testing.T) {
	events := contractEvents(t, contractICS+"modbus-device-id.pcap", "modbus")
	request := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Role"] == "request" })
	require.Equal(t, 43, contractAt[int](t, request.Session, "Function Code"))
	require.Equal(t, "Read Device Identification", contractAt[string](t, request.Session, "Packet Name"))
	require.Equal(t, 14, contractAt[int](t, request.Session, "MEI Type"))
	require.Equal(t, 1, contractAt[int](t, request.Session, "Read Device ID Code"))
	require.Equal(t, 0, contractAt[int](t, request.Session, "Object ID"))

	response := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Role"] == "response" })
	require.Equal(t, "Read Device Identification", contractAt[string](t, response.Session, "In Reply To"))
	require.Equal(t, 0x83, contractAt[int](t, response.Session, "Conformity Level"))
	require.Equal(t, false, contractAt[bool](t, response.Session, "More Follows"))
	require.Equal(t, 0, contractAt[int](t, response.Session, "Next Object ID"))
	require.Equal(t, 3, contractAt[int](t, response.Session, "Number of Objects"))
	require.Equal(t, "Zeek Modbus Test", contractAt[string](t, response.Session, "Vendor Name"))
	require.Equal(t, "Protocol Parsing is fun!", contractAt[string](t, response.Session, "Product Code"))
	require.Equal(t, "1.2.3.6", contractAt[string](t, response.Session, "Major Minor Revision"))
	objects := contractAt[[]map[string]any](t, response.Session, "Objects")
	require.Len(t, objects, 3)
	require.Equal(t, 2, contractAt[int](t, objects[2], "Object ID"))
	require.Equal(t, "1.2.3.6", contractAt[string](t, objects[2], "Value"))
}

func TestCoreContractBACnetDevice(t *testing.T) {
	events := contractEvents(t, contractICS+"bacnet-device-identity.pcap", "bacnet")
	iam := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Device Instance"] == uint32(501) })
	require.Equal(t, "I-Am", contractAt[string](t, iam.Session, "Service"))
	require.Equal(t, uint32(1024), contractAt[uint32](t, iam.Session, "Max APDU Length Accepted"))
	require.Equal(t, "no-segmentation", contractAt[string](t, iam.Session, "Segmentation Supported"))
	require.Equal(t, uint32(85), contractAt[uint32](t, iam.Session, "Vendor ID"))

	property := func(key string) *shark.Event {
		return contractFind(t, events, func(e *shark.Event) bool {
			return e.Session["Object Instance"] == uint32(501) && contractHas(e.Session, key)
		})
	}
	name := property("Object Name")
	require.Equal(t, "ComplexACK", contractAt[string](t, name.Session, "APDU Type"))
	require.Equal(t, uint32(8), contractAt[uint32](t, name.Session, "Object Type"))
	require.Equal(t, uint32(77), contractAt[uint32](t, name.Session, "Property Identifier"))
	require.Equal(t, "PLC_28", contractAt[string](t, name.Session, "Object Name"))
	require.Equal(t, "HIY-054", contractAt[string](t, property("Model Name").Session, "Model Name"))
	require.Equal(t, "4.2.1", contractAt[string](t, property("Firmware Revision").Session, "Firmware Revision"))
	require.Equal(t, "0.5.7", contractAt[string](t, property("Application Software Version").Session, "Application Software Version"))
	require.Equal(t, "bay_7080", contractAt[string](t, property("Location").Session, "Location"))

	// Object names of non-device objects are not device identity.
	for _, e := range events {
		if contractHas(e.Session, "Object Name") {
			require.Equal(t, uint32(8), e.Session["Object Type"])
		}
	}

	lab := contractFind(t, contractEvents(t, "bin-parser/testdata/winlab5013/captures/ics-02-bacnet.pcapng", "bacnet"), func(e *shark.Event) bool {
		return e.Session["Service"] == "I-Am"
	})
	require.Equal(t, uint32(5013), contractAt[uint32](t, lab.Session, "Device Instance"))
	require.Equal(t, uint32(480), contractAt[uint32](t, lab.Session, "Max APDU Length Accepted"))
}

func TestCoreContractENIPListIdentity(t *testing.T) {
	for _, capture := range []struct{ file, profile string }{
		{"enip-list-identity-tcp.pcap", "ethernet-ip-cip-explicit"},
		{"enip-list-identity-udp.pcap", "ethernet-ip-list-identity"},
	} {
		t.Run(capture.file, func(t *testing.T) {
			events := contractEvents(t, contractICS+capture.file, "enip")
			request := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Role"] == "ListIdentity Request" })
			require.Equal(t, capture.profile, request.Profile)
			require.Equal(t, "ListIdentity", contractAt[string](t, request.Session, "Command"))
			require.Equal(t, uint16(0x63), contractAt[uint16](t, request.Session, "Command Code"))

			response := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Role"] == "ListIdentity Response" })
			require.Equal(t, uint16(1), contractAt[uint16](t, response.Session, "Encapsulation Version"))
			require.Equal(t, "10.1.1.164", contractAt[string](t, response.Session, "Socket Address"))
			require.Equal(t, uint16(44818), contractAt[uint16](t, response.Session, "Socket Port"))
			require.Equal(t, uint16(1), contractAt[uint16](t, response.Session, "Vendor ID"))
			require.Equal(t, uint16(12), contractAt[uint16](t, response.Session, "Device Type"))
			require.Equal(t, uint16(58), contractAt[uint16](t, response.Session, "Product Code"))
			require.Equal(t, "4.03", contractAt[string](t, response.Session, "Revision"))
			require.Equal(t, uint16(0x0030), contractAt[uint16](t, response.Session, "Device Status"))
			require.Equal(t, uint32(0x00524d8e), contractAt[uint32](t, response.Session, "Serial Number"))
			require.Equal(t, "1756-ENBT/A", contractAt[string](t, response.Session, "Product Name"))
			require.Equal(t, uint8(3), contractAt[uint8](t, response.Session, "State"))
			if capture.profile == "ethernet-ip-cip-explicit" {
				require.Equal(t, request.ID, response.ResponseTo)
			}
		})
	}
}

// TShark 4.4.19 reports 23 exchanges on tcp.stream 0, then a separate
// FC 3 exception exchange. Frames 44-94 must stay on the same connection.
func TestCoreContractModbusMixedFunctions(t *testing.T) {
	events := contractEvents(t, contractICS+"modbus-functions.pcap", "modbus", pcaputil.WithTCPReassemblyWorkers(1))
	require.Len(t, events, 48)
	for i, e := range events[:46] {
		require.Equal(t, "decoded", e.Status, "event %d: %s", i, e.Error)
		require.Equal(t, events[0].TCPFlowID, e.TCPFlowID)
		require.Equal(t, i/2+1, contractAt[int](t, e.Session, "Transaction ID"))
		if i%2 == 1 {
			require.Equal(t, events[i-1].Session["Packet Name"], contractAt[string](t, e.Session, "In Reply To"))
		}
	}

	require.Equal(t, 7, contractAt[int](t, events[20].Session, "Function Code"))
	require.Equal(t, 0, contractAt[int](t, events[21].Session, "Exception Status"))
	require.Equal(t, 2, contractAt[int](t, events[22].Session, "Diagnostic Code"))
	require.Equal(t, []byte{0, 0}, contractAt[[]byte](t, events[23].Session, "Diagnostic Data"))
	require.Equal(t, 50, contractAt[int](t, events[29].Session, "Byte Count"))
	require.Equal(t, []byte("Zeek Modbus Test-Protocol Parsing is fun!-1.2.3.6\xff"), contractAt[[]byte](t, events[29].Session, "Server ID Data"))
	for i, e := range events[30:34] {
		require.Equal(t, 20+i/2, contractAt[int](t, e.Session, "Function Code"))
		require.Equal(t, "unsupported-function", contractAt[string](t, e.Session, "Semantic Status"))
		require.Equal(t, []byte{0}, contractAt[[]byte](t, e.Fields, "Function Data"))
	}

	mask := events[36].Session
	require.Equal(t, 10, contractAt[int](t, mask, "Address"))
	require.Equal(t, 0xffff, contractAt[int](t, mask, "AND Mask"))
	require.Equal(t, 0xdead, contractAt[int](t, mask, "OR Mask"))
	rw := events[40].Session
	require.Equal(t, 1, contractAt[int](t, rw, "Read Address"))
	require.Equal(t, 4, contractAt[int](t, rw, "Read Quantity"))
	require.Equal(t, 2, contractAt[int](t, rw, "Write Address"))
	require.Equal(t, 3, contractAt[int](t, rw, "Write Quantity"))
	require.Equal(t, []int{170, 187, 204}, contractAt[[]int](t, rw, "Register Values"))
	require.Equal(t, []int{170, 170, 187, 204}, contractAt[[]int](t, events[41].Session, "Register Values"))
	require.Equal(t, 0, contractAt[int](t, events[43].Session, "FIFO Count"))

	id := events[45].Session
	require.Equal(t, 43, contractAt[int](t, id, "Function Code"))
	require.Equal(t, "Zeek Modbus Test", contractAt[string](t, id, "Vendor Name"))
	require.Equal(t, "Protocol Parsing is fun!", contractAt[string](t, id, "Product Code"))
	require.Equal(t, "1.2.3.6", contractAt[string](t, id, "Major Minor Revision"))
	require.Equal(t, 0x83, contractAt[int](t, events[47].Session, "Function Code"))
	require.Equal(t, 2, contractAt[int](t, events[47].Session, "Exception Code"))
}

func TestCoreContractBACnetGlobalBroadcast(t *testing.T) {
	events := contractEvents(t, contractNDPI+"ndpi-bacnet.pcap", "bacnet")
	iams := 0
	for _, e := range events {
		if e.Session["Service"] == "I-Am" && contractHas(e.Session, "Destination Network") {
			iams++
			require.Equal(t, uint16(65535), contractAt[uint16](t, e.Session, "Destination Network"))
			require.Equal(t, uint8(255), contractAt[uint8](t, e.Session, "Hop Count"))
			require.Equal(t, uint32(0), contractAt[uint32](t, e.Session, "Device Instance"))
			require.Equal(t, uint32(260), contractAt[uint32](t, e.Session, "Vendor ID"))
		}
	}
	require.Equal(t, 4, iams)

	numberIs := contractFind(t, events, func(e *shark.Event) bool { return e.Session["Network Message Type"] == uint8(0x13) })
	require.Equal(t, "Network-Number-Is", contractAt[string](t, numberIs.Session, "Network Message"))
	require.Equal(t, []uint16{0}, contractAt[[]uint16](t, numberIs.Session, "Networks"))
}

// TShark 4.4.19, Redline frame 1: dhcp.option.{hostname,vendor_class_id,
// request_list_item} and dhcp.fqdn.{flags,name}.
func TestCoreContractDHCPClient(t *testing.T) {
	req := contractFind(t, contractEvents(t, contractRedline, "dhcp"), func(e *shark.Event) bool {
		return e.Session["Message Type"] == byte(3)
	})
	require.Equal(t, []byte("DESKTOP-9PEA63H"), contractAt[[]byte](t, req.Session, "Hostname"))
	require.Equal(t, []byte("MSFT 5.0"), contractAt[[]byte](t, req.Session, "Vendor Class"))
	require.Equal(t, []uint16{1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252}, contractAt[[]uint16](t, req.Session, "Parameter Request List"))
	require.Equal(t, "1,3,6,15,31,33,43,44,46,47,119,121,249,252", contractAt[string](t, req.Session, "Parameter Request List String"))
	require.Equal(t, byte(0), contractAt[byte](t, req.Session, "Client FQDN Flags"))
	require.Equal(t, "DESKTOP-9PEA63H.coolweathercoat.com", contractAt[string](t, req.Session, "Client FQDN"))
}

// TShark 4.4.19, PsExec frames 4 and 5: ntlmssp.version.* and
// ntlmssp.challenge.target_info.* (also echoed in ntlmssp.ntlmv2_response.*).
func TestCoreContractNTLMMetadata(t *testing.T) {
	events := contractEvents(t, contractPsexec, "smb2")
	for _, tc := range []struct {
		name    string
		build   uint16
		version string
	}{
		{"CHALLENGE", 14393, "10.0.14393"},
		{"AUTHENTICATE", 10586, "10.0.10586"},
	} {
		e := contractFind(t, events, func(e *shark.Event) bool {
			auth, _ := e.Session["Authentication"].(map[string]any)
			m, _ := auth["Mechanism"].(map[string]any)
			return m["Message Name"] == tc.name
		})
		m := contractAt[map[string]any](t, e.Session, "Authentication", "Mechanism")
		require.Equal(t, m, contractAt[map[string]any](t, e.Fields, "Authentication", "Mechanism"))
		require.Equal(t, byte(10), contractAt[byte](t, m, "Product Major Version"))
		require.Equal(t, byte(0), contractAt[byte](t, m, "Product Minor Version"))
		require.Equal(t, tc.build, contractAt[uint16](t, m, "Product Build"))
		require.Equal(t, byte(15), contractAt[byte](t, m, "NTLM Revision"))
		require.Equal(t, tc.version, contractAt[string](t, m, "Version"))
		if tc.name == "CHALLENGE" {
			require.Equal(t, map[string]any{
				"NetBIOS Computer Name": "01566S-WIN16-IR", "NetBIOS Domain Name": "3B",
				"DNS Computer Name": "01566s-win16-ir.threebeesco.com",
				"DNS Domain Name":   "threebeesco.com", "DNS Tree Name": "threebeesco.com",
				"Timestamp": uint64(132396380811663607), // 2020-07-19 13:14:41.166360700 UTC
			}, contractAt[map[string]any](t, m, "Target Info"))
		} else {
			require.NotContains(t, m, "Target Info")
		}
	}
}
