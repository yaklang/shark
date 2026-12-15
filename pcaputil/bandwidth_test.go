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
