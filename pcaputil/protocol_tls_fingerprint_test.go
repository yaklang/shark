package pcaputil

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTLSFingerprintGREASE(t *testing.T) {
	for _, v := range []uint16{0x0a0a, 0x1a1a, 0xfafa} {
		require.True(t, tlsGREASE(v), "%04x", v)
	}
	for _, v := range []uint16{0x0a1a, 0x0a0b, 0x0000, 0x1301} {
		require.False(t, tlsGREASE(v), "%04x", v)
	}
	require.Equal(t, []uint16{0x1301, 0xc02f}, tlsU16List([]byte{0x2a, 0x2a, 0x13, 0x01, 0xc0, 0x2f}))
}

func TestTLSFingerprintServerHelloGREASE(t *testing.T) {
	// TLS 1.2, empty session ID, cipher 0xc02f, null compression.
	body := make([]byte, 35)
	body[0], body[1] = 3, 3
	body = append(body, 0xc0, 0x2f, 0, 0, 8, 0x1a, 0x1a, 0, 0, 0, 23, 0, 0)
	info := make(map[string]any)
	projectTLSHello(info, 2, body, 't')
	require.Equal(t, "771,49199,23", info["JA3S String"])
	require.Equal(t, md5Hex("771,49199,23"), info["JA3S"])
}

func TestTLSFingerprintJA4ALPN(t *testing.T) {
	alpn := func(protocols ...[]byte) []byte {
		var list []byte
		for _, p := range protocols {
			list = append(append(list, byte(len(p))), p...)
		}
		return append([]byte{byte(len(list) >> 8), byte(len(list))}, list...)
	}
	for _, c := range []struct {
		ext  []byte
		want string
	}{
		{nil, "00"},
		{alpn([]byte("h2"), []byte("http/1.1")), "h2"},
		{alpn([]byte("http/1.1")), "h1"},
		{alpn([]byte("h")), "hh"},
		{alpn([]byte{0xab}), "ab"},
		{alpn([]byte{0xab, 0xcd, 0x12}), "a2"},
		{alpn([]byte("h2/")), "6f"},
		{[]byte{0, 1, 0}, "00"},
	} {
		require.Equal(t, c.want, tlsJA4ALPN(c.ext), "%x", c.ext)
	}
}

func TestTLSOfferedALPN(t *testing.T) {
	for name, tc := range map[string]struct {
		ext  []byte
		want []string
	}{
		"two names":        {[]byte{0, 6, 2, 'h', '2', 2, 'h', '3'}, []string{"h2", "h3"}},
		"no extension":     {nil, nil},
		"empty list":       {[]byte{0, 0}, nil},
		"empty name":       {[]byte{0, 4, 2, 'h', '2', 0}, nil},
		"truncated name":   {[]byte{0, 3, 3, 'h', '2'}, nil},
		"bytes after list": {[]byte{0, 3, 2, 'h', '2', 2, 'h', '3'}, nil},
		"list too long":    {[]byte{0, 9, 2, 'h', '2'}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := tlsALPNProtocols(tc.ext)
			require.Equal(t, tc.want, got)
			require.Equal(t, tc.want == nil, err != nil)

			// TLS 1.2, empty session ID, cipher 0xc02f, null compression.
			body := append([]byte{3, 3}, make([]byte, 33)...)
			body = append(body, 0, 2, 0xc0, 0x2f, 1, 0)
			if tc.ext != nil {
				body = append(body, 0, byte(4+len(tc.ext)), 0, 16, 0, byte(len(tc.ext)))
				body = append(body, tc.ext...)
			}
			info := map[string]any{}
			projectTLSHello(info, 1, body, 't')
			require.Contains(t, info, "JA3")
			offered, _ := info["Offered ALPN"].([]string)
			require.Equal(t, tc.want, offered)
		})
	}
	_, err := tlsALPNProtocols([]byte{0, 6, 2, 'h', '2', 2, 'h', '3'}, 1)
	require.ErrorContains(t, err, string(ErrResourceExceeded))
}
