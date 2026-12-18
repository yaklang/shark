package pcaputil

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func fieldEvent(t testing.TB, wire []byte) *ProtocolEvent {
	t.Helper()
	s, err := NewProtocolSession(DefaultParserBudget())
	require.NoError(t, err)
	defer s.Close("test")
	r := s.Feed(0, time.Unix(1, 0), wire)
	require.Nil(t, r.Err)
	require.Len(t, r.Events, 1)
	return r.Events[0]
}

func TestVisitFields(t *testing.T) {
	stop := errors.New("stop")
	for name, wire := range map[string][]byte{"rule": binMQTTConnect, "smb2": smb2NegotiateReq(0x202)} {
		t.Run(name, func(t *testing.T) {
			e := fieldEvent(t, wire)
			want, err := e.GetFields()
			require.NoError(t, err)
			require.NotEmpty(t, want)
			clear(e.Fields)
			clear(e.Session)
			clear(e.Raw)
			require.Error(t, e.VisitFields(nil))
			require.ErrorIs(t, e.VisitFields(func(fields map[string]any) error {
				require.Equal(t, want, fields)
				return stop
			}), stop)
			clear(want)
			again, err := e.GetFields()
			require.NoError(t, err)
			require.NotEmpty(t, again)
			allocs := testing.AllocsPerRun(100, func() {
				err = e.VisitFields(func(fields map[string]any) error {
					if len(fields) != len(again) {
						return stop
					}
					return nil
				})
			})
			require.NoError(t, err)
			require.Zero(t, allocs)
		})
	}
}

func TestVisitFieldsSMB2Ranges(t *testing.T) {
	e := fieldEvent(t, smb2NegotiateReq(0x202))
	span := func(fields map[string]any) []any {
		return fields["Wire Field Ranges"].(map[string]any)["Command"].([]any)
	}
	want := []any{uint64(16), uint64(18)}
	clear(span(e.Fields))
	require.Equal(t, want, span(e.Session))
	clear(span(e.Session))
	got, err := e.GetFields()
	require.NoError(t, err)
	require.Equal(t, want, span(got))
	require.Equal(t, 2, cap(span(got)))
	clear(span(got))
	require.NoError(t, e.VisitFields(func(fields map[string]any) error {
		require.Equal(t, want, span(fields))
		return nil
	}))
}

func TestVisitFieldsRefusal(t *testing.T) {
	e := &ProtocolEvent{nativeTLSObservation: true, sessionError: &ProtocolError{Kind: ErrMalformedMessage},
		Status: "decoded", Fields: map[string]any{"edited": true}, semanticFields: map[string]any{"Record Type": byte(23)}}
	_, want := e.GetFields()
	require.Error(t, want)
	err := e.VisitFields(func(map[string]any) error {
		t.Fatal("refused record reached visitor")
		return nil
	})
	require.Equal(t, want, err)
}

func TestVisitFieldsDeferredQUIC(t *testing.T) {
	capture := t20UDPCapture(t, net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2), 40000, 443, rfc9001ClientInitial())
	var events []*ProtocolEvent
	require.NoError(t, ReplayPcap(bytes.NewReader(capture), WithProtocolDeferred(true),
		WithOnProtocolMessage(func(e *ProtocolEvent) { events = append(events, e) })))
	require.Len(t, events, 1)
	e := events[0]
	require.Equal(t, "deferred", e.Status)
	require.Nil(t, e.Fields)
	clear(e.Raw)
	clear(e.Session)
	want, err := e.GetFields()
	require.NoError(t, err)
	require.Equal(t, rfcHex("8394c8f03e515708"), want["DCID"])
	require.NoError(t, e.VisitFields(func(fields map[string]any) error {
		require.Equal(t, want, fields)
		return nil
	}))
	clear(want["DCID"].([]byte))
	decoded, err := e.Decode()
	require.NoError(t, err)
	require.Equal(t, rfcHex("8394c8f03e515708"), protocolFields(decoded)["DCID"])
	require.Equal(t, true, decoded["session"].(map[string]any)["Authentication Verified"])
}

func TestVisitFieldsTLSContext(t *testing.T) {
	s, err := NewProtocolSessionWithOptions(DefaultParserBudget(), WithSessionTransport("tcp"), WithSessionPorts(40000, 443))
	require.NoError(t, err)
	defer s.Close("test")
	offer := tlsResumptionPSKs([][]byte{[]byte("ticket")}, []uint32{3}, []int{32})
	feed := func(dir int, wire []byte) *ProtocolEvent {
		t.Helper()
		r := s.Feed(dir, time.Unix(1, 0), wire)
		require.Nil(t, r.Err)
		require.Len(t, r.Events, 1)
		return r.Events[0]
	}
	feed(0, tlsResumptionRecord(reliabilityHS(1, tlsResumptionPSKClient(nil, offer, 0))))
	hello := feed(1, tlsResumptionRecord(reliabilityHS(2, tlsResumptionPSKServer(nil, 0))))
	record := append([]byte{23, 3, 3, 0, 17}, make([]byte, 17)...)
	first := feed(1, record)
	selection := func(fields map[string]any) map[string]any {
		return fields["Session Establishment"].(map[string]any)["PSK Selection"].(map[string]any)
	}
	clear(selection(hello.Session))
	clear(selection(first.Session))
	second := feed(1, record)
	require.Equal(t, uint16(0), selection(second.Session)["Selected Identity"])
	for _, e := range []*ProtocolEvent{hello, first, second} {
		require.NoError(t, e.VisitFields(func(fields map[string]any) error {
			require.Equal(t, uint16(0), selection(fields)["Selected Identity"])
			return nil
		}))
	}
}

func BenchmarkEventFields(b *testing.B) {
	for _, tc := range []struct {
		name string
		wire []byte
	}{{"Rule", binMQTTConnect}, {"SMB2", smb2NegotiateReq(0x202)}} {
		e := fieldEvent(b, tc.wire)
		b.Run(tc.name+"/GetFields", func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if fields, err := e.GetFields(); err != nil || len(fields) == 0 {
					b.Fatal(err)
				}
			}
		})
		b.Run(tc.name+"/VisitFields", func(b *testing.B) {
			visit := func(fields map[string]any) error {
				if len(fields) == 0 {
					b.Fatal("empty fields")
				}
				return nil
			}
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if err := e.VisitFields(visit); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestSMB2HeaderOwnership(t *testing.T) {
	e := fieldEvent(t, smb2NegotiateReq(0x202))
	header := e.Session["Header"].(map[string]any)
	for name, nested := range header["Wire Field Ranges"].(map[string]any) {
		flat := e.Session["Wire Field Ranges"].(map[string]any)[name].([]any)
		require.Equal(t, flat, nested)
		clear(flat)
		require.NotEqual(t, flat, nested)
	}
	e.Session["Signature"].([]byte)[0] = 1
	require.Zero(t, header["Signature"].([]byte)[0])
}
