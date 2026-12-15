package pcaputil

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMessageBufferOwnership(t *testing.T) {
	for _, tc := range []struct {
		name     string
		capacity int
		transfer bool
	}{
		{"full", 6, true}, {"boundedSlack", 9, true},
		{"largeBacking", 10, false}, {"prefix", 6, false}, {"borrowed", 6, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &binFlow{a: &binParser{}}
			d := &f.directions[0]
			d.buffer = make([]byte, 6, tc.capacity)
			copy(d.buffer, "abcdef")
			f.a.buffered.Store(int64(tc.capacity))
			raw := d.buffer
			switch tc.name {
			case "prefix":
				raw = raw[:3]
			case "borrowed":
				raw = bytes.Clone(raw)
			}
			message := f.ownMessage(d, raw)
			require.Equal(t, raw, message)
			require.Equal(t, tc.transfer, &message[0] == &raw[0])
			if tc.transfer {
				require.Nil(t, d.buffer)
				require.Equal(t, len(message), cap(message))
				require.Equal(t, tc.capacity, d.transferredCapacity)
			} else {
				raw[0] = 'z'
				require.Equal(t, byte('a'), message[0])
			}
			require.Equal(t, int64(tc.capacity), f.a.buffered.Load())
			f.a.config.MaxBufferedBytes = tc.capacity
			require.ErrorIs(t, f.reserveSession(1), errBinContext)
			f.release(d)
			require.Zero(t, d.transferredCapacity)
			f.release(d)
			require.Zero(t, f.a.buffered.Load())
		})
	}
}

func TestMQTTReassemblyFieldOwnership(t *testing.T) {
	pub := binMQTTPublish(1024)
	seq := uint32(1 + len(binMQTTConnect))
	steps := []tcpStep{{syn: true}, {seq: 1, data: string(binMQTTConnect)},
		{seq: seq, data: string(pub[:512])}, {seq: seq + 512, data: string(pub[512:])}}
	seq += uint32(len(pub))
	steps = append(steps, tcpStep{seq: seq, data: string(pub) + string(pub)}, tcpStep{seq: seq + 2*uint32(len(pub)), fin: true})
	for _, deferred := range []bool{false, true} {
		t.Run(fmt.Sprintf("deferred=%v", deferred), func(t *testing.T) {
			capture := binTestPcap(t, steps, 1883, false, false)
			events, stats, err := binReplay(t, capture, 1, WithBinParserDeferred(deferred))
			require.NoError(t, err)
			require.Len(t, events, 4)
			require.Zero(t, stats.BufferedBytes)
			clear(capture)
			for i, e := range events[1:] {
				require.Equal(t, pub, e.Raw)
				require.NotNil(t, e.SourceBytes.CompletedIn)
				require.NotEmpty(t, e.SourceBytes.PacketRefs)
				if i == 0 {
					require.Len(t, e.SourceBytes.PacketRefs, 2)
					require.Equal(t, uint64(4), e.SourceBytes.CompletedIn.Number)
				} else {
					require.Len(t, e.SourceBytes.PacketRefs, 1)
					require.Equal(t, uint64(5), e.SourceBytes.CompletedIn.Number)
				}
				e.SourceBytes.PacketRefs[len(e.SourceBytes.PacketRefs)-1].Number = 0
				require.NotZero(t, e.SourceBytes.CompletedIn.Number)
				first, err := e.Decode()
				require.NoError(t, err)
				payload := func(result map[string]any) []byte {
					return result["fields"].(map[string]any)["Application Message"].([]byte)
				}
				golden := bytes.Repeat([]byte{'x'}, 1024)
				require.Equal(t, golden, payload(first))
				clear(e.Raw)
				clear(e.Session)
				clear(payload(first))
				clear(first["metadata"].(map[string]any)["Publish Flags"].(map[string]any))
				if !deferred {
					clear(e.Fields["Application Message"].([]byte))
					clear(e.Metadata.(map[string]any))
				}
				again, err := e.Decode()
				require.NoError(t, err)
				require.Equal(t, golden, payload(again))
				require.Equal(t, false, again["metadata"].(map[string]any)["Publish Flags"].(map[string]any)["DUP"])
			}
		})
	}
}

func TestDNSCorrelationKeyCompatibility(t *testing.T) {
	e := &ProtocolEvent{Domain: CaptureDomain{Section: 123, Interface: -1, Encapsulation: "vlan/42"}, Transport: "udp"}
	const src, dst = "[2001:db8::1]:65535", "[2001:db8::2]:53"
	flow := ^uint64(0)
	require.Equal(t, fmt.Sprintf("%v/%s/%s/%d/%s/%s", e.Domain, "dns", e.Transport, flow, src, dst), dnsOwner(e, "dns", flow, src, dst))
	wire := []byte{4, 'A', '.', 0xff, 'Z', 0}
	q := map[string]any{"ID": uint16(65535), "Opcode": uint16(15), "Questions": []map[string]any{
		{"Name Wire": wire, "Type": uint16(65535), "Class": uint16(1)},
		{"Name Wire": []byte{0}, "Type": 28, "Class": 1},
	}}
	require.Equal(t, "65535/15/04612eff7a00/65535/1/00/28/1", dnsQuestionKey(q))
	require.Equal(t, []byte{4, 'A', '.', 0xff, 'Z', 0}, wire)
	q["Questions"] = []map[string]any{}
	require.Equal(t, "65535/15", dnsQuestionKey(q))
}

func TestCloseDelimitedMessageAccounting(t *testing.T) {
	s, err := NewProtocolSession(DefaultParserBudget())
	require.NoError(t, err)
	req := []byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
	resp := []byte("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbody")
	require.Len(t, s.Feed(0, time.Unix(1, 0), req).Events, 1)
	require.True(t, s.Feed(1, time.Unix(2, 0), resp).NeedMore)
	events := s.Close(string(TrafficFlowCloseReason_FIN))
	require.Len(t, events, 1)
	require.Equal(t, resp, events[0].Raw)
	require.EqualValues(t, len(req)+len(resp), s.Stats().MessageBytes)
	require.Zero(t, s.Stats().BufferedBytes)
}
