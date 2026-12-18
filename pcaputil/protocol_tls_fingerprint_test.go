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
