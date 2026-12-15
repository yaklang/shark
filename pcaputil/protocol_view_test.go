package pcaputil

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProtocolViewQueryKey(t *testing.T) {
	question := func(labels []byte) []byte {
		w := []byte{0xfe, 0xff, 0x29, 0, 0, 1, 0, 0, 0, 0, 0, 0}
		w = append(w, labels...)
		return append(w, 0xff, 0xff, 0x80, 1)
	}
	maxName := bytes.Repeat(append([]byte{63}, bytes.Repeat([]byte("A"), 63)...), 3)
	maxName = append(maxName, 61)
	maxName = append(maxName, bytes.Repeat([]byte("z"), 61)...)
	maxName = append(maxName, 0)
	for _, name := range [][]byte{{0}, {5, 'A', '.', 0xff, '\\', 0, 0}, maxName} {
		w := question(name)
		f, err := DecodeDNSMessage(w, 1)
		require.NoError(t, err)
		id, key, ok := dnsQueryKey(w)
		require.True(t, ok)
		require.Equal(t, dnsIdentity(f), id)
		require.Equal(t, dnsQuestionKey(f), key)
	}
	query := question([]byte{1, 'a', 0})
	for _, invalid := range [][]byte{nil, query[:len(query)-1], append(bytes.Clone(query), 0), question([]byte{0xc0, 12}), question([]byte{64, 0}), question(append([]byte{1, 'a'}, maxName...))} {
		_, _, ok := dnsQueryKey(invalid)
		require.False(t, ok)
	}
	for _, index := range []int{2, 5, 7, 9, 11} {
		w := bytes.Clone(query)
		w[index] ^= 0x80
		_, _, ok := dnsQueryKey(w)
		require.False(t, ok)
	}
}

func TestProtocolViewDNSAssociation(t *testing.T) {
	c := NewDefaultConfig()
	require.NoError(t, WithOnProtocolView(func(ProtocolView) {})(c))
	require.NoError(t, c.prepareBinParser())
	a := c.binParser
	query := dnsQuery(123, "MiXeD.example", 1)[2:]
	request := &ProtocolEvent{Transport: "udp", Source: "192.0.2.1:3456", Destination: "192.0.2.2:53", Length: len(query)}
	require.True(t, a.decodeNativeDatagram(request, query, 3456, 53))
	require.Equal(t, "deferred", request.Status)
	require.Nil(t, request.semanticFields)
	require.Nil(t, request.Fields)
	require.NotContains(t, request.Session, "DNS")
	require.NotZero(t, request.ID)
	// Do not request any fields. The response still matches this query.
	response := dnsAResponse(123, "mixed.example", [4]byte{192, 0, 2, 123})[2:]
	reply := &ProtocolEvent{Transport: "udp", Source: request.Destination, Destination: request.Source, Length: len(response)}
	require.True(t, a.decodeNativeDatagram(reply, response, 53, 3456))
	require.Equal(t, request.ID, reply.ResponseTo)
	fields, err := (ProtocolView{e: reply}).Fields()
	require.NoError(t, err)
	require.Len(t, fields["Answers"], 1)
	bad := &ProtocolEvent{Transport: "udp", Source: request.Source, Destination: request.Destination, Length: len(query) - 1}
	require.True(t, a.decodeNativeDatagram(bad, query[:len(query)-1], 3456, 53))
	_, err = (ProtocolView{e: bad}).Fields()
	require.Error(t, err)
	require.NoError(t, c.finishBinParser())
}

func TestProtocolViewSubscription(t *testing.T) {
	raw := protocolAPICapture(t)
	called := false
	opt := WithOnProtocolView(func(ProtocolView) { called = true })
	var owned []*ProtocolEvent
	require.NoError(t, ReplayPcap(bytes.NewReader(raw), opt, WithOnProtocolMessage(func(e *ProtocolEvent) { owned = append(owned, e) })))
	require.False(t, called)
	require.Len(t, owned, 2)
	require.NotEmpty(t, owned[1].Fields)
	require.NoError(t, ReplayPcap(bytes.NewReader(raw), opt, WithOnProtocolView(nil)))
	require.False(t, called)
	var stats ProtocolStats
	err := ReplayPcap(bytes.NewReader(raw), WithOnProtocolStats(func(s ProtocolStats) { stats = s }), WithOnProtocolView(func(ProtocolView) { panic("consumer") }))
	require.ErrorContains(t, err, "protocol callback panic: consumer")
	require.NotZero(t, stats.CallbackPanics)
}
