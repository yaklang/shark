package ntlm

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

// token builds a message of type typ whose descriptor at each offset names
// the given payload, after the VERSION structure when flags announce one.
func token(typ, flags uint32, payload map[int]string) []byte {
	header, flagsAt := map[uint32]int{1: 32, 2: 48, 3: 64}[typ], map[uint32]int{1: 12, 2: 20, 3: 60}[typ]
	w := make([]byte, header)
	copy(w, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(w[8:], typ)
	binary.LittleEndian.PutUint32(w[flagsAt:], flags)
	if flags&0x02000000 != 0 {
		w = append(w, 10, 0, 0x61, 0x4a, 0, 0, 0, 15)
	}
	for at := 12; at < header; at += 4 {
		if value, ok := payload[at]; ok {
			binary.LittleEndian.PutUint16(w[at:], uint16(len(value)))
			binary.LittleEndian.PutUint32(w[at+4:], uint32(len(w)))
			w = append(w, value...)
		}
	}
	return w
}

func TestParseFields(t *testing.T) {
	fields := map[string]any{}
	m, err := Parse(fields, token(3, 0x02000001, map[int]string{12: "LM", 20: "NTNT", 28: "D\x00", 36: "u\x00", 44: "W\x00", 52: "key"}))
	require.NoError(t, err)
	require.Equal(t, Message{Type: 3, Flags: 0x02000001, LMResponse: []byte("LM"), NTResponse: []byte("NTNT"), Domain: []byte("D\x00"), User: []byte("u\x00"), Workstation: []byte("W\x00"), SessionKey: []byte("key")}, m)
	require.Equal(t, "10.0.19041", fields["Version"])
	text, ok, err := m.Text(m.Domain)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, "D", text)
	_, _, err = m.Text([]byte{0, 0xd8})
	require.Error(t, err)

	fields = map[string]any{}
	m, err = Parse(fields, token(2, flagUnicode|flagTarget|flagTargetInfo, map[int]string{12: "S\x00", 40: "\x01\x00\x04\x00P\x00C\x00\x00\x00\x00\x00"}))
	require.NoError(t, err)
	require.Equal(t, []byte("S\x00"), m.Target)
	require.Equal(t, map[string]any{"Target Info": map[string]any{"NetBIOS Computer Name": "PC"}}, fields)
}

// MS-NLMP 2.2.1.1 and 2.2.1.2: a descriptor whose flag is clear is ignored on
// receipt, whatever it holds, and NEGOTIATE names are OEM text.
func TestParseFlagGates(t *testing.T) {
	for typ, gates := range map[uint32]map[int]uint32{1: {16: flagDomain, 24: flagWorkstation}, 2: {12: flagTarget, 40: flagTargetInfo}} {
		for at, flag := range gates {
			w := token(typ, flagUnicode, map[int]string{at: "ABCD"})
			binary.LittleEndian.PutUint32(w[at+4:], 0xfffffff0)
			m, err := Parse(map[string]any{}, w)
			require.NoError(t, err)
			require.Equal(t, Message{Type: typ, Flags: flagUnicode}, m)
			_, err = Parse(map[string]any{}, w[:len(w)-4])
			require.NoError(t, err)

			flagsAt := map[uint32]int{1: 12, 2: 20}[typ]
			binary.LittleEndian.PutUint32(w[flagsAt:], flagUnicode|flag)
			_, err = Parse(map[string]any{}, w)
			require.Error(t, err, "type %d descriptor %d", typ, at)
		}
	}
	m, err := Parse(map[string]any{}, token(1, flagUnicode|flagDomain, map[int]string{16: "CORP"}))
	require.NoError(t, err)
	_, ok, err := m.Text(m.Domain)
	require.NoError(t, err)
	require.False(t, ok)
}

func TestParseBounds(t *testing.T) {
	const version = 0x02000000
	for typ, flags := range map[uint32]uint32{1: version | flagDomain, 2: version | flagTarget, 3: version} {
		at := map[uint32]int{1: 16, 2: 12, 3: 28}[typ]
		w := token(typ, flags, map[int]string{at: "ABCD"})
		_, err := Parse(map[string]any{}, w)
		require.NoError(t, err)
		for cut := range w {
			_, err := Parse(map[string]any{}, w[:cut])
			require.Error(t, err, "type %d cut at %d", typ, cut)
		}
		// Inside VERSION, one past the end, and an offset that would wrap.
		for _, offset := range []uint32{uint32(len(w)) - 5, uint32(len(w)) - 3, 0xffffffff} {
			binary.LittleEndian.PutUint32(w[at+4:], offset)
			_, err := Parse(map[string]any{}, w)
			require.Error(t, err, "type %d offset %d", typ, offset)
		}
	}
	for _, w := range [][]byte{nil, []byte("NTLMSSP\x00\x04\x00\x00\x00"), append(token(3, 0, nil), make([]byte, 65535)...)} {
		_, err := Parse(map[string]any{}, w)
		require.Error(t, err)
	}
}
