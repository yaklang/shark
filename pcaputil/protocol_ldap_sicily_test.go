package pcaputil

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProtocolSessionLDAPSicilyNTLMBindRedactionAndCleartextContinuation(t *testing.T) {
	tlv := func(tag byte, body []byte) []byte {
		out := []byte{tag}
		switch n := len(body); {
		case n < 128:
			out = append(out, byte(n))
		case n < 256:
			out = append(out, 0x81, byte(n))
		default:
			out = append(out, 0x82, byte(n>>8), byte(n))
		}
		return append(out, body...)
	}
	msg := func(id byte, opTag byte, opBody []byte) []byte {
		return tlv(0x30, append([]byte{0x02, 0x01, id}, tlv(opTag, opBody)...))
	}
	bindReq := func(id byte, dn string, choiceTag byte, creds []byte) []byte {
		body := append([]byte{0x02, 0x01, 0x03}, tlv(0x04, []byte(dn))...)
		body = append(body, tlv(choiceTag, creds)...)
		return msg(id, 0x60, body)
	}
	bindResp := func(id byte, serverCreds []byte) []byte {
		body := append([]byte{0x0a, 0x01, 0x00}, tlv(0x04, serverCreds)...)
		body = append(body, 0x04, 0x00)
		return msg(id, 0x61, body)
	}

	negSentinel := []byte("NTLMSSP\x00\x01\x00\x00\x00SICILY-NEGOTIATE-SECRET\xff")
	chalSentinel := append([]byte("NTLMSSP\x00\x02\x00\x00\x00SICILY-CHALLENGE-SECRET"), bytes.Repeat([]byte{0xfe, 0x80}, 130)...)
	authSentinel := append([]byte("NTLMSSP\x00\x03\x00\x00\x00SICILY-RESPONSE-SECRET"), bytes.Repeat([]byte{0xaa, 0xbb}, 90)...)

	searchBody := append([]byte{0x04, 0x00, 0x0a, 0x01, 0x00, 0x0a, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x01, 0x01, 0x00}, []byte{0x87, 0x0b, 'o', 'b', 'j', 'e', 'c', 't', 'C', 'l', 'a', 's', 's', 0x30, 0x00}...)
	steps := []struct {
		dir      int
		wire     []byte
		wantName string
		secret   []byte
	}{
		{dir: 0, wire: bindReq(1, "", 0x89, nil), wantName: "BindRequest"},
		{dir: 1, wire: bindResp(1, []byte("NTLM")), wantName: "BindResponse"},
		{dir: 0, wire: bindReq(2, "NTLM", 0x8a, negSentinel), wantName: "BindRequest", secret: negSentinel},
		{dir: 1, wire: bindResp(2, chalSentinel), wantName: "BindResponse", secret: chalSentinel},
		{dir: 0, wire: bindReq(3, "NTLM", 0x8b, authSentinel), wantName: "BindRequest", secret: authSentinel},
		{dir: 1, wire: bindResp(3, nil), wantName: "BindResponse"},
		{dir: 0, wire: msg(4, 0x63, searchBody), wantName: "SearchRequest"},
		{dir: 1, wire: msg(4, 0x65, []byte{0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}), wantName: "SearchResultDone"},
	}

	session, err := NewProtocolSession(DefaultParserBudget())
	require.NoError(t, err)
	t.Cleanup(func() { session.Close("FIN") })
	require.Equal(t, ProbeAccept, session.Probe(steps[0].wire).Verdict)

	for i, step := range steps {
		result := session.Feed(step.dir, time.Unix(int64(i+1), 0), step.wire)
		require.Nil(t, result.Err, "step %d (%s)", i, step.wantName)
		require.Len(t, result.Events, 1, "step %d (%s)", i, step.wantName)
		ev := result.Events[0]
		require.Equal(t, "ldap", ev.Protocol)
		require.Equal(t, "decoded", ev.Status)
		require.Equal(t, step.wantName, ev.Session["Message Name"])

		decoded, err := ev.Decode()
		require.NoError(t, err, "step %d Decode()", i)
		if len(step.secret) > 0 {
			encoded, err := json.Marshal(decoded)
			require.NoError(t, err)
			projection := string(encoded)
			require.Contains(t, projection, `"Redacted":true`, "step %d must redact Sicily NTLMSSP credentials", i)
			require.NotContains(t, projection, "SICILY-", "step %d clear secret leaked", i)
			require.NotContains(t, projection, base64.StdEncoding.EncodeToString(step.secret), "step %d base64 secret leaked", i)
		}
	}
}
