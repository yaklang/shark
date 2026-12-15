package pcaputil

import (
	"bytes"
	"testing"
)

// BenchmarkMQTTReplay includes pcap input, TCP reassembly, MQTT framing,
// structured decoding, delivery and EOF. The denominator is unique TCP data.
func BenchmarkMQTTReplay(b *testing.B) {
	for _, order := range []string{"Ordered", "ReorderedDuplicate"} {
		b.Run(order, func(b *testing.B) {
			const n = 256
			steps := []tcpStep{{syn: true}, {seq: 1, data: string(binMQTTConnect)}}
			seq := uint32(1 + len(binMQTTConnect))
			publish := string(binMQTTPublish(1024))
			for j := 0; j < n; j++ {
				mid := len(publish) / 2
				first := tcpStep{seq: seq, data: publish[:mid]}
				last := tcpStep{seq: seq + uint32(mid), data: publish[mid:]}
				if order == "Ordered" {
					steps = append(steps, first, last)
				} else {
					steps = append(steps, last, last, first)
				}
				seq += uint32(len(publish))
			}
			steps = append(steps, tcpStep{seq: seq, fin: true})
			data := binTestPcap(b, steps, 1883, false, false)
			b.SetBytes(int64(seq - 1))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				messages := 0
				err := ReplayPcap(bytes.NewReader(data), WithTCPReassemblyWorkers(1), WithOnProtocolMessage(func(e *ProtocolEvent) {
					if e.Protocol == "mqtt" && e.Status == "decoded" && e.Fields != nil {
						messages++
					}
				}))
				if err != nil || messages != n+1 {
					b.Fatalf("decoded %d MQTT messages: %v", messages, err)
				}
			}
		})
	}
}

// BenchmarkTraffic replays the same MQTT stream across Ethernet MTU-sized
// segments, including messages split across records and coalesced messages.
// SetBytes counts unique TCP bytes. Frame rates exclude the pcap container.
func BenchmarkTraffic(b *testing.B) {
	for _, tc := range []struct {
		name   string
		size   int
		stream bool
	}{
		{"Publish128", 128, false},
		{"Publish1024", 1024, false},
		{"Publish16384", 16384, false},
		{"Publish65536", 65536, false},
		{"ReassemblyOnly", 16384, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			// At least 256 messages for small packets and 16 for large ones.
			n := max(16, min(1024, (1<<20)/tc.size))
			publish := binMQTTPublish(tc.size)
			wire := append(bytes.Clone(binMQTTConnect), bytes.Repeat(publish, n)...)
			steps := []tcpStep{{syn: true}}
			for i := 0; i < len(wire); i += 1460 {
				steps = append(steps, tcpStep{seq: uint32(i + 1), data: string(wire[i:min(i+1460, len(wire))])})
			}
			steps = append(steps, tcpStep{seq: uint32(1 + len(wire)), fin: true})
			data := binTestPcap(b, steps, 1883, false, false)
			frameBytes := len(data) - 24 - 16*len(steps)
			b.SetBytes(int64(len(wire)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				received, messages := 0, 0
				opts := []CaptureOption{WithTCPReassemblyWorkers(1)}
				if tc.stream {
					opts = append(opts, WithTCPReassemblyStream(64<<10), WithOnTrafficFlowOnDataFrameReassembled(func(_ *TrafficFlow, _ *TrafficConnection, frame *TrafficFrame) {
						received += len(frame.Payload)
					}))
				} else {
					opts = append(opts, WithOnProtocolMessage(func(e *ProtocolEvent) {
						if e.Protocol != "mqtt" || e.Status != "decoded" || e.Fields == nil {
							return
						}
						if messages > 0 {
							payload, _ := e.Fields["Application Message"].([]byte)
							if len(payload) != tc.size || payload[0] != 'x' || payload[len(payload)-1] != 'x' {
								return
							}
						}
						received += len(e.Raw)
						messages++
					}))
				}
				err := ReplayPcap(bytes.NewReader(data), opts...)
				if err != nil || received != len(wire) || !tc.stream && messages != n+1 {
					b.Fatalf("got %d bytes in %d messages, expected %d bytes: %v", received, messages, len(wire), err)
				}
			}
			b.StopTimer()
			perSec := float64(b.N) / b.Elapsed().Seconds()
			b.ReportMetric(float64(frameBytes)*8*perSec/1e6, "frame-Mbit/s")
			b.ReportMetric(float64(len(steps))*perSec, "packets/s")
			if !tc.stream {
				b.ReportMetric(float64(n+1)*perSec, "messages/s")
			}
		})
	}
}
