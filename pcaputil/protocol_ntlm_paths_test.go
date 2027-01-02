package pcaputil

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/bin-parser/parser"
)

// DCE/RPC verifiers and the SMB, HTTP and LDAP envelopes name some fields
// differently, but must accept the same tokens and read the same values.
func requireNTLMPathsAgree(t testing.TB, w []byte) {
	t.Helper()
	rpc, ok := parser.ParseNTLMSSPFields(w)
	envelope, err := decodeNTLMEnvelope(w)
	require.Equal(t, err == nil, ok, "%x: %v", w, err)
	if !ok {
		return
	}
	require.Equal(t, envelope["Message Type"], rpc["Message Type"])
	require.EqualValues(t, envelope["Negotiate Flags"], rpc["Negotiate Flags"])
	for _, key := range []string{"Version", "Product Major Version", "Product Minor Version", "Product Build", "NTLM Revision", "Target Info"} {
		require.Equal(t, envelope[key], rpc[key], key)
	}
	for key, other := range map[string]string{"Domain": "Domain", "Workstation": "Workstation", "User Name": "User", "Target Name": "Target Name"} {
		if text, ok := envelope[key]; ok {
			require.Equal(t, text, rpc[other], key)
		} else if _, oem := envelope[key+" Bytes"]; !oem && rpc[other] != nil {
			require.Empty(t, rpc[other], key)
		}
	}
	for key, other := range map[string]string{"NT Response Bytes": "NT Response Length", "LM Response Bytes": "LM Response Length", "Session Key Bytes": "Session Key Length"} {
		if n, ok := envelope[key]; ok {
			require.EqualValues(t, n, rpc[other], key)
		}
	}
}

func ntlmPathTokens() [][]byte {
	negotiate := make([]byte, 40, 44)
	copy(negotiate, "NTLMSSP\x00\x01")
	binary.LittleEndian.PutUint32(negotiate[12:], 0x02001001)
	negotiate[16], negotiate[20] = 4, 40
	authenticate := assetNTLMToken(3)
	binary.LittleEndian.PutUint16(authenticate[36:], 4)
	return [][]byte{append(negotiate, "CORP"...), assetNTLMToken(2), append(authenticate, 0x3d, 0xd8, 0x00, 0xde)}
}

func TestNTLMPathsAgree(t *testing.T) {
	for _, w := range ntlmPathTokens() {
		requireNTLMPathsAgree(t, w)
		_, ok := parser.ParseNTLMSSPFields(w)
		require.True(t, ok)
		for cut := range w {
			requireNTLMPathsAgree(t, w[:cut])
		}
		// Every header byte in turn: flags, lengths and offsets.
		for i := 8; i < len(w); i++ {
			for _, b := range []byte{0, 1, 0x7f, 0xd8, 0xff} {
				old := w[i]
				w[i] = b
				requireNTLMPathsAgree(t, w)
				w[i] = old
			}
		}
	}

	// A lone surrogate is refused instead of becoming U+FFFD, and NEGOTIATE
	// must hold the VERSION its flags announce.
	user := ntlmPathTokens()[2]
	_, ok := parser.ParseNTLMSSPFields(append(user[:len(user)-2:len(user)-2], 'a', 0))
	require.False(t, ok)
	_, ok = parser.ParseNTLMSSPFields(ntlmPathTokens()[0][:32])
	require.False(t, ok)
}

func FuzzNTLMPathsAgree(f *testing.F) {
	for _, w := range ntlmPathTokens() {
		f.Add(w)
	}
	f.Fuzz(func(t *testing.T, w []byte) { requireNTLMPathsAgree(t, w) })
}
