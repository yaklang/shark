package pcaputil

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/bin-parser/parser"
)

func TestDHCPClientOptions(t *testing.T) {
	w := dhcpMsg(1, 3, 1, []byte{1, 2, 3, 4, 5, 6})[:243]
	w = append(w, 52, 1, 1, 55, 2, 6, 1, 81, 12, 5, 0, 0)
	w = append(w, "\x03lab\x03net\x00"...)
	w = append(w, 255)
	copy(w[108:], []byte{55, 2, 6, 252, 255})
	fields, err := decodeDHCP4(w, 16)
	require.NoError(t, err)
	session, err := NewProtocolSession(DefaultParserBudget())
	require.NoError(t, err)
	defer session.Close("FIN")
	result := session.Feed(0, time.Unix(1, 0), w)
	require.Nil(t, result.Err)
	require.Len(t, result.Events, 1)
	clear(w)
	for _, m := range []map[string]any{fields, result.Events[0].Session} {
		require.Equal(t, []uint16{6, 1, 6, 252}, m["Parameter Request List"])
		require.Equal(t, "6,1,6,252", m["Parameter Request List String"])
		require.Equal(t, byte(5), m["Client FQDN Flags"])
		require.Equal(t, "lab.net", m["Client FQDN"])
	}
	for _, name := range []string{"", "\x00", "\x03a", "\xc0\x00", "\x01a\x00\x01b"} {
		m := map[string]any{}
		dhcpClientFQDN(m, []byte("\x04\x00\x00"+name), false)
		require.NotContains(t, m, "Client FQDN")
	}
}

func assetDHCP6Packet(t *testing.T) []byte {
	w := []byte{1, 1, 2, 3, 0, 39, 0, 11, 1}
	w = append(w, "\x04desk\x03lab\x00"...)
	w = append(w, 0, 16, 0, 10, 0, 0, 1, 55)
	w = append(w, "\x00\x04MSFT"...)
	return sessionDatagramPCAP(t, []sessionStep{{0, w}}, 547)
}

// TShark 4.4.19 dhcpv6.client_fqdn_flags, dhcpv6.client_domain,
// dhcpv6.vendorclass.enterprise and dhcpv6.vendorclass.data.
func TestCoreContractDHCPv6Client(t *testing.T) {
	events, _, err := binReplay(t, assetDHCP6Packet(t), 1)
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Equal(t, "decoded", events[0].Status, events[0].Error)
	options := events[0].Session["Options"].([]map[string]any)
	require.Len(t, options, 2)
	require.Equal(t, byte(1), options[0]["Client FQDN Flags"])
	require.Equal(t, "desk.lab.", options[0]["Client FQDN"])
	require.Equal(t, uint32(311), options[1]["Enterprise Number"])
	require.Equal(t, []string{"MSFT"}, options[1]["Vendor Class"])

	partial := map[string]any{}
	dhcpClientFQDN(partial, []byte("\x01\x04desk"), true)
	require.Equal(t, "desk", partial["Client FQDN"])

	// TShark 4.4 displays only the first item. Preserve every opaque class.
	m := map[string]any{}
	dhcp6VendorClass(m, []byte("\x00\x00\x01\x37\x00\x04MSFT\x00\x05class"), 16)
	require.Equal(t, []string{"MSFT", "class"}, m["Vendor Class"])

	for _, b := range [][]byte{{1}, {1, 2, 3, 4, 0, 4, 'a'}, {1, 2, 3, 4, 0, 1, 'a', 0}} {
		m := map[string]any{}
		dhcp6VendorClass(m, b, 16)
		require.Empty(t, m)
	}
}

func assetNTLMToken(typ byte) []byte {
	header := 48
	if typ == 3 {
		header = 64
	}
	w := make([]byte, header+8)
	copy(w, "NTLMSSP\x00")
	w[8] = typ
	copy(w[header:], []byte{10, 0, 0x61, 0x4a, 0, 0, 0, 15})
	if typ == 3 {
		binary.LittleEndian.PutUint32(w[60:], 0x02000001)
		for at := 12; at <= 52; at += 8 {
			w[at+4] = 72
		}
		return w
	}
	binary.LittleEndian.PutUint32(w[20:], 0x02800001)
	w[40], w[42], w[44] = 12, 12, 56
	return append(w, 1, 0, 4, 0, 'P', 0, 'C', 0, 0, 0, 0, 0)
}

func assetNTLMCarriers(t *testing.T) (http, ldap []byte) {
	challenge, auth := assetNTLMToken(2), assetNTLMToken(3)
	request := []byte("GET / HTTP/1.1\r\nHost: example.test\r\n")
	response := []byte("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nWWW-Authenticate: NTLM " + base64.StdEncoding.EncodeToString(challenge) + "\r\n\r\n")
	authorized := append(bytes.Clone(request), "Authorization: NTLM "+base64.StdEncoding.EncodeToString(auth)+"\r\n\r\n"...)
	http = sessionTestPCAP(t, []sessionStep{{0, append(request, 13, 10)}, {1, response}, {0, authorized}}, 80, 0, false, false)

	bind := func(token []byte) []byte {
		sasl := ldapSessionTLV(4, []byte("GSS-SPNEGO"))
		if token != nil {
			sasl = append(sasl, ldapSessionTLV(4, token)...)
		}
		return ldapSessionMsg(0x60, append([]byte{2, 1, 3, 4, 0}, ldapSessionTLV(0xa3, sasl)...))
	}
	wrap := func(token []byte) []byte {
		value := ldapSessionTLV(0xa2, ldapSessionTLV(4, token))
		if token[8] == 2 {
			oid := []byte{6, 10, 0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10}
			value = append(ldapSessionTLV(0xa1, oid), value...)
		}
		return ldapSessionTLV(0xa1, ldapSessionTLV(0x30, value))
	}
	reply := ldapSessionMsg(0x61, append([]byte{10, 1, 14, 4, 0, 4, 0}, ldapSessionTLV(0x87, wrap(challenge))...))
	done := ldapSessionMsg(0x61, []byte{10, 1, 0, 4, 0, 4, 0})
	ldap = sessionTestPCAP(t, []sessionStep{{0, bind(nil)}, {1, reply}, {0, bind(wrap(auth))}, {1, done}}, 389, 0, false, false)
	return
}

// TShark 4.4.19 frames 5 and 6 in both HTTP and LDAP show 10.0.19041,
// revision 15, with challenge.target_info.nb_computer_name = PC.
func TestNTLMMetadataCarriers(t *testing.T) {
	http, ldap := assetNTLMCarriers(t)
	for proto, pcap := range map[string][]byte{"http": http, "ldap": ldap} {
		t.Run(proto, func(t *testing.T) {
			events, _, err := binReplay(t, pcap, 1)
			require.NoError(t, err)
			if proto == "ldap" {
				require.Len(t, events, 4)
				require.Equal(t, uint64(0), events[3].Session["Result Code"])
			} else {
				require.Len(t, events, 3)
			}
			require.NotContains(t, events[0].Session, "Authentication")
			for i, e := range events[1:3] {
				require.Equal(t, proto, e.Protocol)
				require.Equal(t, "decoded", e.Status, e.Error)
				auth, _ := e.Session["Authentication"].(map[string]any)
				require.Equal(t, uint32(2+i), auth["Message Type"])
				require.Equal(t, "10.0.19041", auth["Version"])
				require.Equal(t, false, auth["Authentication Verified"])
				if i == 0 {
					require.Equal(t, map[string]any{"NetBIOS Computer Name": "PC"}, auth["Target Info"])
				}
				if proto == "ldap" {
					data, err := json.Marshal(e.Session)
					require.NoError(t, err)
					require.NotContains(t, string(data), "Mechanism Token")
					require.NotContains(t, string(data), "Decoded Bytes")
					require.NotContains(t, string(data), "Server Challenge")
				}
			}
		})
	}
	for _, typ := range []byte{2, 3} {
		token := assetNTLMToken(typ)
		rpc, ok := parser.ParseNTLMSSPFields(token)
		require.True(t, ok)
		require.Equal(t, "10.0.19041", rpc["Version"])
		base, sizeAt, dir := 63, 51, 0
		if typ == 2 {
			base, sizeAt, dir = 47, 43, 1
		}
		smb := smb1SetupWire(typ == 2, 2, 0, 0)
		// Even-sized security blobs require one pad byte before Native OS.
		wire := append(append(bytes.Clone(smb[:base]), token...), 0)
		wire = append(wire, smb[base+3:]...)
		binary.BigEndian.PutUint32(wire, uint32(len(wire)-4))
		binary.LittleEndian.PutUint16(wire[sizeAt:], uint16(len(token)))
		binary.LittleEndian.PutUint16(wire[base-2:], uint16(len(wire)-base))
		event := smb1FeedComplete(t, smb1SetupSession(t), dir, wire)
		auth := event.Session["Authentication"].(map[string]any)
		require.Equal(t, rpc["Version"], auth["Version"])
		require.Equal(t, rpc["Target Info"], auth["Target Info"])
	}
}

func TestNTLMMetadataBounds(t *testing.T) {
	for _, typ := range []byte{2, 3} {
		w := assetNTLMToken(typ)
		for cut := range w {
			_, err := decodeNTLMEnvelope(w[:cut])
			require.Error(t, err)
			_, ok := parser.ParseNTLMSSPFields(w[:cut])
			require.False(t, ok)
		}
		w[map[byte]int{2: 23, 3: 63}[typ]] = 0
		m, err := decodeNTLMEnvelope(w)
		require.NoError(t, err)
		require.NotContains(t, m, "Version")
	}
	for _, change := range []func([]byte){
		func(b []byte) { b[2] = 255 },
		func(b []byte) { b[2] = 3 },
		func(b []byte) { b[5] = 0xd8 },
		func(b []byte) { b[8] = 7 },
		func(b []byte) { b[10] = 1 },
	} {
		w := assetNTLMToken(2)
		change(w[56:])
		m, err := decodeNTLMEnvelope(w)
		require.NoError(t, err)
		require.Equal(t, 12, m["Target Info Bytes"])
		require.NotContains(t, m, "Target Info")
	}
}

func TestNTLMCarrierBoundaries(t *testing.T) {
	token := assetNTLMToken(2)
	value := base64.StdEncoding.EncodeToString(token)
	headers := map[string]any{"Proxy-Authenticate": []string{"Negotiate, nTlM " + value}}
	require.Equal(t, "10.0.19041", httpNTLMAuthentication(headers, true)["Version"])
	require.Nil(t, httpNTLMAuthentication(headers, false))
	for _, header := range []string{"Basic " + value, `Basic realm="a, NTLM ` + value + `, b"`, "NTLM ?", "NTLM " + value + "!"} {
		require.Nil(t, httpNTLMValue(header, true))
	}
	for _, header := range []string{`Basic realm="corp", NTLM ` + value, `Digest realm="a, \" b", nonce="x", NTLM ` + value} {
		require.Equal(t, "10.0.19041", httpNTLMValue(header, true)["Version"], header)
	}
	info := map[string]any{}
	ldapNTLMAuthentication(info, "PLAIN", ldapSessionTLV(4, token), 4)
	ldapBindResponseNTLM(info, "GSS-SPNEGO", append([]byte{10, 1, 14, 4, 0}, ldapSessionTLV(4, token)...))
	require.Empty(t, info)
}
