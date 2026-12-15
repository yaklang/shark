package parser

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStructuredDCERPCCalls(t *testing.T) {
	for _, typ := range []byte{0, 2} {
		for _, size := range []int{24, 25, 200, 4096} {
			wire := bytes.Repeat([]byte{0xab}, size)
			copy(wire, []byte{5, 0, typ, 3, 16, 0, 0, 0, 0, 0, 0, 0})
			binary.LittleEndian.PutUint16(wire[8:], uint16(size))
			const rule = "application-layer.dcerpc"
			want, err := parseStructuredFallback(wire, rule, "DCERPC")
			require.NoError(t, err)
			_, ok := captureDCERPCStructured(wire)
			require.True(t, ok)
			got, err := ParseStructured(wire, rule, "DCERPC")
			require.NoError(t, err)
			clear(wire)
			require.Equal(t, want, got)
		}
	}
	for _, tc := range []struct {
		offset int
		value  byte
	}{
		{0, 4}, {1, 1}, {2, 11}, {3, 0x83}, {4, 0}, {5, 1}, {8, 23}, {8, 25}, {10, 1},
	} {
		w := make([]byte, 24)
		copy(w, []byte{5, 0, 0, 3, 16, 0, 0, 0, 24})
		w[tc.offset] = tc.value
		_, ok := captureDCERPCStructured(w)
		require.False(t, ok)
	}
}

func TestStructuredNetworkControlOwnership(t *testing.T) {
	wg := make([]byte, 148)
	wg[0], wg[4] = 1, 7
	for _, tc := range []struct {
		entry string
		wire  []byte
	}{
		{"NBSSControl", []byte{0x82, 0, 0, 0}},
		{"TelnetMessage", []byte("sample")},
		{"TelnetMessage", []byte{255, 250, 1, 255, 240}},
		{"WireGuardMessage", wg},
	} {
		const rule = "network_control_fields"
		plan, err := PrepareStructured(rule, tc.entry)
		require.NoError(t, err)
		want, err := parseStructuredFallback(tc.wire, rule, tc.entry)
		require.NoError(t, err)
		got, err := plan.Parse(tc.wire)
		require.NoError(t, err)
		clear(tc.wire)
		require.Equal(t, want, got)
	}
	wire := []byte{0x82, 0, 0, 1}
	_, err := ParseStructured(wire, "network_control_fields", "NBSSControl")
	_, expected := parseStructuredFallback(wire, "network_control_fields", "NBSSControl")
	require.Error(t, expected)
	require.EqualError(t, err, expected.Error())
}

func cldapSearch(user, filter, attr []byte) []byte {
	tlv := func(tag byte, data []byte) []byte {
		// Include long-form BER lengths, even for small elements.
		return append([]byte{tag, 0x82, byte(len(data) >> 8), byte(len(data))}, data...)
	}
	search := []byte{4, 0, 10, 1, 2, 10, 1, 3, 2, 1, 0, 2, 2, 0, 2, 1, 1, 255}
	search = append(search, filter...)
	search = append(search, tlv(0x30, attr)...)
	msg := append([]byte{2, 1, 34}, user...)
	return tlv(0x30, append(msg, tlv(0x63, search)...))
}

func TestStructuredCLDAPSearch(t *testing.T) {
	const rule = "application-layer.cldap"
	require.True(t, captureStructuredRules()["cldap"])
	for _, tc := range []struct{ user, filter, attrs []byte }{
		{nil, []byte{0x87, 1, 'a'}, nil},
		{[]byte{4, 0}, []byte{0xa2, 3, 0x87, 1, 'x'}, []byte{4, 0}},
		{[]byte{4, 1, 0xff}, []byte{0xa0, 11, 0xa3, 6, 4, 1, 'a', 4, 1, 0, 0x87, 1, 'x'}, []byte{4, 1, 'x', 4, 1, 'y'}},
		{nil, []byte{0xa1, 6, 0x87, 1, 'x', 0x87, 1, 'y'}, append([]byte{4, 0x81, 128}, bytes.Repeat([]byte{'z'}, 128)...)},
	} {
		wire := cldapSearch(tc.user, tc.filter, tc.attrs)
		want, err := parseStructuredFallback(wire, rule, "CLDAP")
		require.NoError(t, err)
		for i := range wire {
			_, ok := captureCLDAPStructured(wire[:i])
			require.False(t, ok)
		}
		_, ok := captureCLDAPStructured(wire)
		require.True(t, ok)
		got, err := ParseStructured(wire, rule, "CLDAP")
		require.NoError(t, err)
		clear(wire)
		require.Equal(t, want, got)
	}
	for _, bad := range [][]byte{{0xa2, 6, 0x87, 1, 'a', 0x87, 1, 'x'}, {0x87, 0}, {0x87, 0x80}, {0xa3, 2, 4, 0}, {0x87, 0x84, 255, 255, 255, 255}, {0x9f, 1, 'z'}} {
		wire := cldapSearch(nil, bad, nil)
		_, ok := captureCLDAPStructured(wire)
		require.False(t, ok)
		_, want := parseStructuredFallback(wire, rule, "CLDAP")
		require.Error(t, want)
		_, err := ParseStructured(wire, rule, "CLDAP")
		require.EqualError(t, err, want.Error())
	}
}

// Successful direct decodes must reproduce the embedded rule exactly.
// A miss always runs the interpreter and need not imply an invalid input.
func FuzzStructuredCLDAP(f *testing.F) {
	f.Add(cldapSearch(nil, []byte{0x87, 1, 'a'}, nil))
	f.Add(cldapSearch([]byte{4, 0}, []byte{0xa2, 3, 0x87, 1, 'x'}, []byte{4, 0}))
	f.Fuzz(func(t *testing.T, wire []byte) {
		if got, ok := captureCLDAPStructured(wire); ok {
			want, err := parseStructuredFallback(wire, "application-layer.cldap", "CLDAP")
			require.NoError(t, err)
			require.Equal(t, want["fields"], got)
			require.Nil(t, want["metadata"])
		}
	})
}
