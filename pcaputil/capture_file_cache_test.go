package pcaputil

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestFileReplayWithCaptureCache(t *testing.T) {
	var file bytes.Buffer
	w := pcapgo.NewWriter(&file)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	frame := make([]byte, 60)
	for range 2 {
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{CaptureLength: len(frame), Length: len(frame)}, frame))
	}
	name := filepath.Join(t.TempDir(), "input.pcap")
	require.NoError(t, os.WriteFile(name, file.Bytes(), 0o600))

	for _, tt := range []struct {
		name    string
		options []CaptureOption
	}{
		{"offline reader", nil},
		{"native filter", []CaptureOption{WithBPFFilter("len >= 60")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			packets := 0
			require.NoError(t, Start(append(tt.options,
				WithContext(ctx),
				WithFile(name),
				WithEnableCache(true),
				WithEveryPacket(func(gopacket.Packet) { packets++ }),
			)...))
			require.NoError(t, ctx.Err(), "file replay must end at EOF")
			require.Equal(t, 2, packets)
		})
	}
	require.ErrorContains(t, Start(WithFile(name), WithEnableCache(true), WithTCPReassemblyWorkers(2)), "exclusive")
}
