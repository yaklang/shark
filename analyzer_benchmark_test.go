package shark_test

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/gopacket/gopacket/pcapgo"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"
)

// Exercise the sensor path with borrowed frames, flow accounting, owned
// events and synchronous field visits. Use the same five classic PCAPs
// and check the same packet and event totals as EnterpriseReplay.
func BenchmarkEnterpriseAnalyzer(b *testing.B) {
	benchmarkEnterprise(b, func(raw []byte, r *replayCounts) (shark.Stats, error) {
		reader, err := pcapgo.NewReader(bytes.NewReader(raw))
		if err != nil {
			return shark.Stats{}, err
		}
		var stats shark.Stats
		var visitErr error
		a, err := pcaputil.NewPacketAnalyzer(
			pcaputil.WithCaptureReplayClock(),
			pcaputil.WithTCPReassemblyOptions(pcaputil.TCPReassemblyOptions{AllowIncomplete: true}),
			pcaputil.WithTCPReassemblyWorkers(1),
			pcaputil.WithOnTCPReassemblyStats(r.capture),
			pcaputil.WithOnProtocolStats(func(s shark.Stats) { stats = s }),
			pcaputil.WithOnFlowRecord(func(*pcaputil.FlowRecord) {}),
			pcaputil.WithOnProtocolMessage(func(e *shark.Event) {
				r.observe(e.Protocol, e.Status, e.Length)
				if e.Status == "decoded" && visitErr == nil {
					visitErr = e.VisitFields(func(fields map[string]any) error {
						if fields == nil {
							return errors.New("missing decoded fields")
						}
						return nil
					})
				}
			}),
		)
		if err != nil {
			return stats, err
		}
		for {
			data, ci, err := reader.ZeroCopyReadPacketData()
			if err == io.EOF {
				err = a.Close()
				return stats, errors.Join(err, visitErr)
			}
			if err == nil {
				err = a.Feed(data, ci, reader.LinkType())
			}
			if err != nil {
				return stats, errors.Join(err, a.Close())
			}
		}
	})
}
