package pcaputil

import (
	"context"
	"io"
	"net"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
)

func TestFlowEarlyStreamReader(t *testing.T) {
	var reader io.Reader
	w, _ := recordAnalyzer(t, false, WithOnTrafficFlowCreated(func(f *TrafficFlow) {
		reader = f.ClientConn.GetBuffer()
	}))
	w.tcp("192.0.2.1", "192.0.2.2", 1000, 80, 1, 0, "S", "")
	w.tcp("192.0.2.1", "192.0.2.2", 1000, 80, 2, 1, "PA", "data")
	require.NoError(t, w.a.Close())
	require.NotNil(t, reader)
	data, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.Equal(t, "data", string(data))
}

func TestFlowAddrHashMatchesStringHash(t *testing.T) {
	p := NewTrafficPool(context.Background())
	defer p.Close()
	for _, c := range []struct {
		network  string
		src, dst *net.TCPAddr
	}{
		{"tcp4", &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}, &net.TCPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 80}},
		{"tcp4", &net.TCPAddr{IP: net.IPv4(10, 0, 0, 9).To4(), Port: 80}, &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 65535}},
		{"tcp6", &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1234}, &net.TCPAddr{IP: net.ParseIP("2001:db8:0:0:1::2"), Port: 80}},
		{"tcp6", &net.TCPAddr{IP: net.ParseIP("fe80::1"), Port: 1, Zone: "eth0"}, &net.TCPAddr{IP: net.ParseIP("::"), Port: 0}},
	} {
		require.Equal(t, p.flowhash(c.network, c.src.String(), c.dst.String()), p.addrHash(c.network, c.src, c.dst))
		require.Equal(t, p.addrHash(c.network, c.src, c.dst), p.addrHash(c.network, c.dst, c.src))
	}
}

// With its 8-byte malloc header a flow must fit the 768-byte size class; the
// next class costs 128 more bytes per flow.
func TestTrafficFlowSizeClass(t *testing.T) {
	require.LessOrEqual(t, unsafe.Sizeof(TrafficFlow{}), uintptr(760))
}
