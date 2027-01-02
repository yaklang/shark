package pcaputil

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// vnTest feeds datagrams of one client/server pair to a native QUIC decoder.
type vnTest struct {
	*testing.T
	a *binParser
}

var (
	vnClientCID = []byte("client!!")
	vnFirstDCID = []byte("initial!")
	vnRetryCID  = []byte("retry-id")
)

func newVNTest(t *testing.T) vnTest {
	c := NewDefaultConfig()
	require.NoError(t, WithOnProtocolMessage(func(*ProtocolEvent) {})(c))
	require.NoError(t, c.prepareBinParser())
	t.Cleanup(func() { require.NoError(t, c.finishBinParser()) })
	return vnTest{t, c.binParser}
}

func (v vnTest) feed(dir int, wire []byte) *ProtocolEvent {
	v.Helper()
	ends := [2]string{"192.0.2.1:40000", "192.0.2.2:14443"}
	es, ok := v.a.decodeQUICDatagram(&ProtocolEvent{Transport: "udp", Source: ends[dir], Destination: ends[1-dir], Timestamp: time.Unix(100, 0)}, wire)
	require.True(v, ok)
	require.Len(v, es, 1)
	return es[0]
}

func (v vnTest) client(dcid, token []byte, pn byte) *ProtocolEvent {
	v.Helper()
	return v.feed(0, versionedTestInitial(v.T, quicVersion1, dcid, dcid, vnClientCID, token, pn, 0))
}

func (v vnTest) negotiate(versions ...uint32) *ProtocolEvent {
	v.Helper()
	return v.feed(1, quicVersionNegotiation(vnClientCID, vnFirstDCID, versions...))
}

func TestQUICVersionNegotiationEndsUnansweredAttempt(t *testing.T) {
	v := newVNTest(t)
	first := v.client(vnFirstDCID, nil, 0)
	vn := v.negotiate(quicVersion2)
	require.Equal(t, true, vn.Session["Attempt Abandoned"])
	require.Equal(t, first.FlowID, vn.FlowID)
	require.Empty(t, v.a.udpSessions.entries)
	restart := v.client([]byte("restart!"), nil, 0)
	require.Empty(t, restart.Error)
	require.NotEqual(t, first.FlowID, restart.FlowID)
}

// RFC 9000 6.2 and RFC 8999 6: the client discards these packets, so the
// connection goes on.
func TestQUICVersionNegotiationKeepsLiveConnection(t *testing.T) {
	retry := func(v vnTest) {
		require.Empty(v, v.feed(1, retryIdentityPacket(vnFirstDCID, vnClientCID, vnRetryCID, []byte("token"))).Error)
	}
	for name, tc := range map[string]struct {
		before   func(vnTest)
		versions []uint32
	}{
		"lists the attempted version": {versions: []uint32{quicVersion2, quicVersion1}},
		"after Retry":                 {before: retry, versions: []uint32{quicVersion2}},
		"after Retry was answered": {before: func(v vnTest) {
			retry(v)
			require.Empty(v, v.client(vnRetryCID, []byte("token"), 1).Error)
		}, versions: []uint32{quicVersion2}},
		"after server Initial": {before: func(v vnTest) {
			require.Empty(v, v.feed(1, versionedTestInitial(v.T, quicVersion1, vnFirstDCID, vnClientCID, []byte("server!!"), nil, 0, 1)).Error)
		}, versions: []uint32{quicVersion2}},
		"after server Handshake only": {before: func(v vnTest) { v.quic().spaces[1][quicSpaceHandshake].init = true }, versions: []uint32{quicVersion2}},
		"after server 1-RTT only":     {before: func(v vnTest) { v.quic().spaces[1][quicSpaceApplication].init = true }, versions: []uint32{quicVersion2}},
		"after close":                 {before: func(v vnTest) { v.quic().closed = true }, versions: []uint32{quicVersion2}},
	} {
		t.Run(name, func(t *testing.T) {
			v := newVNTest(t)
			first := v.client(vnFirstDCID, nil, 0)
			if tc.before != nil {
				tc.before(v)
			}
			for range 2 {
				vn := v.negotiate(tc.versions...)
				require.Equal(t, first.FlowID, vn.FlowID)
				require.NotContains(t, vn.Session, "Attempt Abandoned")
			}
			require.Len(t, v.a.udpSessions.entries, 1)
			require.Equal(t, first.FlowID, v.client(vnFirstDCID, nil, 2).FlowID)
		})
	}
}

// A refused packet retires the connection; its CID history must survive.
func TestQUICVersionNegotiationOverBudgetKeepsRetiredCID(t *testing.T) {
	v := newVNTest(t)
	first := v.client(vnFirstDCID, nil, 0)
	v.a.config.MaxBufferedBytes = int(v.a.buffered.Load())
	vn := v.negotiate(repeatVersion(quicVersion2, 1000)...)
	require.ErrorContains(t, vn.sessionError, string(ErrResourceExceeded))
	require.Nil(t, vn.Session)
	require.True(t, v.quic().retired)
	late := v.client(vnFirstDCID, nil, 1)
	require.Equal(t, "context-required", late.Status)
	require.Equal(t, first.FlowID, late.FlowID)

	vn = v.negotiate(quicVersion2)
	require.Equal(t, "observed-retired-CID", vn.Admission)
	require.Equal(t, quicNativeProfile(quicVersion1), vn.Profile, "a VN has no version of its own")
}

func (v vnTest) quic() *binQUIC {
	v.Helper()
	require.Len(v, v.a.udpSessions.entries, 1)
	for _, el := range v.a.udpSessions.entries {
		return el.Value.(*binUDPEntry).flow.quic
	}
	return nil
}

func repeatVersion(version uint32, n int) []uint32 {
	versions := make([]uint32, n)
	for i := range versions {
		versions[i] = version
	}
	return versions
}
