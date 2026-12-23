package pcaputil_test

import (
	"bytes"
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/pcaputil"
)

func TestReplayPcapTrailingUnexpectedEOFAllowIncomplete(t *testing.T) {
	full := buildMinimalHTTPExchangePCAP(
		[]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		[]byte("HTTP/1.1 200\r\nContent-Length: 2\r\n\r\nOK"),
	)
	// Locate the start offset of the last PCAP record to simulate mid-record truncation at EOF.
	r, err := pcaputil.NewCaptureReader(bytes.NewReader(full))
	require.NoError(t, err)
	var totalPkts uint64
	var lastRecordLen int
	for {
		b, _, rErr := r.ReadPacketData()
		if rErr == io.EOF {
			break
		}
		require.NoError(t, rErr)
		totalPkts++
		lastRecordLen = 16 + len(b)
	}
	require.Greater(t, totalPkts, uint64(4))
	lastStart := len(full) - lastRecordLen

	for _, cut := range []int{lastStart + 1, lastStart + 8, lastStart + 16, len(full) - 1} {
		truncated := full[:cut]
		for _, workers := range []int{1, 4} {
			t.Run(fmt.Sprintf("cut=%d/w=%d", cut-lastStart, workers), func(t *testing.T) {
				// 1. Default AllowIncomplete=false must return io.ErrUnexpectedEOF.
				errStrict := pcaputil.ReplayPcap(
					bytes.NewReader(truncated),
					pcaputil.WithTCPReassemblyOptions(pcaputil.TCPReassemblyOptions{Workers: workers, AllowIncomplete: false}),
				)
				require.ErrorIs(t, errStrict, io.ErrUnexpectedEOF)

				// 2. AllowIncomplete=true must deliver all prior packets/messages and record TruncatedCaptures == 1.
				var stats pcaputil.TCPReassemblyStats
				var decoded int
				errRelaxed := pcaputil.ReplayPcap(
					bytes.NewReader(truncated),
					pcaputil.WithTCPReassemblyOptions(pcaputil.TCPReassemblyOptions{Workers: workers, AllowIncomplete: true}),
					pcaputil.WithTCPReassemblyStats(func(s pcaputil.TCPReassemblyStats) { stats = s }),
					pcaputil.WithOnProtocolMessage(func(e *pcaputil.ProtocolEvent) {
						if e.Status == "decoded" {
							decoded++
						}
					}),
				)
				require.NoError(t, errRelaxed)
				require.Equal(t, totalPkts-1, stats.CapturedPackets)
				require.Equal(t, uint64(1), stats.TruncatedCaptures)
				require.Equal(t, 2, decoded)
			})
		}
	}
}
