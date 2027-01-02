package pcaputil

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestReplayTCPIdleClockDoesNotUseProcessingDelay(t *testing.T) {
	wire := binTestPcap(t, []tcpStep{{seq: 99, syn: true}, {seq: 100, data: "a"}, {seq: 101, data: "b"}}, 65001, false, false)
	for _, workers := range []int{1, 2, 4} {
		for _, delay := range []time.Duration{0, 25 * time.Millisecond} {
			t.Run(fmt.Sprintf("w%d/%v", workers, delay), func(t *testing.T) {
				var mu sync.Mutex
				var observed []uint64
				var payload bytes.Buffer
				packets := 0
				err := ReplayPcap(bytes.NewReader(wire),
					WithTCPReassemblyOptions(TCPReassemblyOptions{AllowIncomplete: true, Stream: true, IdleTimeout: 5 * time.Millisecond, Workers: workers, WorkerBatchPackets: 1}),
					WithBeforeTransportPacket(func(gopacket.Packet) {
						packets++
						if packets == 2 {
							time.Sleep(delay) // captured timestamps remain 1.234 us apart
						}
					}),
					WithOnTrafficFlowPacket(func(flow *TrafficFlow, _ *TrafficConnection, _ []PacketReference, _ time.Time) {
						mu.Lock()
						observed = append(observed, flow.Index)
						mu.Unlock()
					}),
					WithOnTrafficFlowOnDataFrameArrived(func(_ *TrafficFlow, _ *TrafficConnection, frame *TrafficFrame) {
						mu.Lock()
						_, _ = payload.Write(frame.Payload)
						mu.Unlock()
					}))
				require.NoError(t, err)
				require.Equal(t, "ab", payload.String())
				require.Len(t, observed, 3)
				require.Equal(t, observed[0], observed[1], "decoder scheduling delay must not expire captured TCP identity")
				require.Equal(t, observed[0], observed[2])
			})
		}
	}
}

func replayClockWire(t *testing.T, times []time.Time) []byte {
	t.Helper()
	input := binTestPcap(t, []tcpStep{{seq: 99, syn: true}, {seq: 100, data: "a"}, {seq: 101, data: "b"}}, 65001, false, false)
	r, err := pcapgo.NewReader(bytes.NewReader(input))
	require.NoError(t, err)
	var out bytes.Buffer
	w := pcapgo.NewWriterNanos(&out)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for _, ts := range times {
		wire, ci, err := r.ReadPacketData()
		require.NoError(t, err)
		ci.Timestamp = ts
		require.NoError(t, w.WritePacket(ci, wire))
	}
	return out.Bytes()
}

func TestReplayTCPDefaultAndExplicitCapturedIdle(t *testing.T) {
	wire := replayClockWire(t, []time.Time{time.Unix(100, 0), time.Unix(160, 0), time.Unix(220, 0)})
	for _, explicit := range []bool{false, true} {
		t.Run(fmt.Sprint(explicit), func(t *testing.T) {
			options := TCPReassemblyOptions{Stream: true, AllowIncomplete: true}
			if explicit {
				options.IdleTimeout = 30 * time.Second
			}
			var ids []uint64
			err := ReplayPcap(bytes.NewReader(wire), WithTCPReassemblyOptions(options), WithOnTrafficFlowPacket(func(flow *TrafficFlow, _ *TrafficConnection, _ []PacketReference, _ time.Time) {
				ids = append(ids, flow.Index)
			}))
			require.NoError(t, err)
			require.Len(t, ids, 3)
			if explicit {
				require.NotEqual(t, ids[0], ids[1])
				require.NotEqual(t, ids[1], ids[2])
			} else {
				require.Equal(t, ids[0], ids[1], "a valid captured keepalive gap is not an implicit peer close")
				require.Equal(t, ids[0], ids[2])
			}
		})
	}
}

func TestPacketAnalyzerReplayClockMatchesReader(t *testing.T) {
	wire := replayClockWire(t, []time.Time{time.Unix(100, 0), time.Unix(100, 1000), time.Unix(100, 2000)})
	var ids []uint64
	analyzer, err := NewPacketAnalyzer(WithCaptureReplayClock(), WithTCPReassemblyOptions(TCPReassemblyOptions{AllowIncomplete: true, IdleTimeout: 5 * time.Millisecond}),
		WithOnProtocolMessage(func(*ProtocolEvent) {}), WithOnTrafficFlowPacket(func(flow *TrafficFlow, _ *TrafficConnection, _ []PacketReference, _ time.Time) {
			ids = append(ids, flow.Index)
		}))
	require.NoError(t, err)
	defer analyzer.Close()
	r, err := pcapgo.NewReader(bytes.NewReader(wire))
	require.NoError(t, err)
	for i := 0; i < 3; i++ {
		raw, ci, err := r.ReadPacketData()
		require.NoError(t, err)
		if i == 1 {
			time.Sleep(25 * time.Millisecond)
		}
		require.NoError(t, analyzer.Feed(raw, ci, layers.LinkTypeEthernet))
	}
	require.Len(t, ids, 3)
	require.Equal(t, ids[0], ids[1])
	require.Equal(t, ids[0], ids[2])
	require.NoError(t, analyzer.Close())
}
