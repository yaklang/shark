package pcaputil

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"github.com/yaklang/pcap"
	"github.com/yaklang/shark/internal/utils"
)

func liveTestReader(read func() (gopacket.Packet, error)) *livePacketReader {
	return &livePacketReader{read: read, gone: func() bool { return false }, retry: time.Millisecond, limit: 100 * time.Millisecond, poll: 20 * time.Millisecond}
}

func TestLiveReaderRecoversAfterInterruption(t *testing.T) {
	packet := gopacket.NewPacket(make([]byte, 60), layers.LayerTypeEthernet, gopacket.Lazy)
	interrupted := func(n int) (steps []error) {
		for range n {
			steps = append(steps, pcap.NextErrorReadError)
		}
		return steps
	}
	idle := errors.New("block")
	for _, tc := range []struct {
		name  string
		steps []error
	}{
		{"one-error", append([]error{nil}, append(interrupted(1), nil, io.EOF)...)},
		{"repeated-errors", append([]error{nil}, append(interrupted(10), nil, io.EOF)...)},
		{"idle-timeouts-between-errors", []error{nil, pcap.NextErrorReadError, pcap.NextErrorTimeoutExpired, pcap.NextErrorReadError, nil, io.EOF}},
		{"blocked-reads-between-errors", []error{nil, pcap.NextErrorReadError, idle, pcap.NextErrorReadError, idle, pcap.NextErrorReadError, nil, io.EOF}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := tc.steps
			r := liveTestReader(func() (gopacket.Packet, error) {
				if steps[0] == idle {
					time.Sleep(70 * time.Millisecond)
					steps = steps[1:]
				}
				err := steps[0]
				steps = steps[1:]
				if err != nil {
					return nil, err
				}
				return packet, nil
			})
			packets := 0
			require.NoError(t, r.run(context.Background(), func(gopacket.Packet) { packets++ }))
			require.Equal(t, 2, packets)
		})
	}
}

func TestLiveReaderReportsPersistentErrors(t *testing.T) {
	r := liveTestReader(func() (gopacket.Packet, error) { return nil, pcap.NextErrorReadError })
	start := time.Now()
	require.ErrorIs(t, r.run(context.Background(), func(gopacket.Packet) {}), pcap.NextErrorReadError)
	require.GreaterOrEqual(t, time.Since(start), r.limit)
}

func TestLiveReaderReportsRemovedDevice(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	var reads atomic.Int32
	r := liveTestReader(func() (gopacket.Packet, error) {
		if reads.Add(1) > 1 {
			<-release // a removed device reports one error and then stays silent
		}
		return nil, pcap.NextErrorReadError
	})
	r.gone = func() bool { return true }
	require.ErrorIs(t, r.run(context.Background(), func(gopacket.Packet) {}), pcap.NextErrorReadError)
}

func TestLiveReaderCancellation(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	r := liveTestReader(func() (gopacket.Packet, error) { <-release; return nil, io.EOF })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	require.NoError(t, r.run(ctx, func(gopacket.Packet) {}))
}

func TestLiveCaptureReportsReadErrorAtEndOfInput(t *testing.T) {
	var file bytes.Buffer
	w := pcapgo.NewWriter(&file)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	file.Write([]byte{1, 2, 3}) // a partial record header
	name := filepath.Join(t.TempDir(), "input.pcap")
	require.NoError(t, os.WriteFile(name, file.Bytes(), 0o600))
	// An offline handle without a configured filename takes the live path.
	handle, err := OpenFile(name)
	require.NoError(t, err)
	defer handle.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conf := NewDefaultConfig()
	conf.trafficPool = newTrafficPool(ctx, conf.tcpPoolOptions())
	defer conf.trafficPool.Close()
	err = _open(conf, ctx, WrapPcapHandle(handle))
	require.ErrorIs(t, err, pcap.NextErrorReadError)
	require.ErrorContains(t, err, "truncated")
}

// Opt in inside a disposable network namespace, for example:
// PCAPX_LIVE_TEST_NETNS=1 unshare -Urn go test ./pcaputil -run TestLiveCaptureLink
func TestLiveCaptureLinkDownAndRemoval(t *testing.T) {
	if os.Getenv("PCAPX_LIVE_TEST_NETNS") == "" || runtime.GOOS != "linux" {
		t.Skip("set PCAPX_LIVE_TEST_NETNS inside a disposable network namespace")
	}
	ip := func(args ...string) {
		out, err := exec.Command("ip", args...).CombinedOutput()
		require.NoError(t, err, "ip %v: %s", args, out)
	}
	for _, name := range []string{"shark0", "shark1"} {
		ip("link", "add", name, "type", "veth", "peer", "name", name+"p")
		ip("addr", "add", map[string]string{"shark0": "192.0.2.1/30", "shark1": "192.0.2.5/30"}[name], "dev", name)
		ip("link", "set", name+"p", "up")
		ip("link", "set", name, "up")
	}
	devices := cachedFindAllDevs
	cachedFindAllDevs = utils.CacheFunc(60, pcap.FindAllDevs)
	defer func() { cachedFindAllDevs = devices }()
	start := func(devices ...string) (*atomic.Int64, chan error) {
		packets, done := new(atomic.Int64), make(chan error, 1)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go func() {
			done <- Start(WithContext(ctx), WithDevice(devices...), WithEveryPacket(func(gopacket.Packet) { packets.Add(1) }))
		}()
		return packets, done
	}
	send := func(name string) {
		h, err := pcap.OpenLive(name, 65535, false, pcap.BlockForever)
		require.NoError(t, err)
		defer h.Close()
		require.NoError(t, h.WritePacketData(make([]byte, 60)))
	}
	receives := func(packets *atomic.Int64, name string) {
		t.Helper()
		before := packets.Load()
		require.Eventually(t, func() bool { send(name); return packets.Load() > before }, 5*time.Second, 50*time.Millisecond)
	}
	single, singleDone := start("shark0")
	both, bothDone := start("shark0", "shark1")
	receives(single, "shark0")
	receives(both, "shark0")

	ip("link", "set", "shark0", "down")
	time.Sleep(1500 * time.Millisecond) // span at least one device check
	ip("link", "set", "shark0", "up")
	receives(single, "shark0")
	receives(both, "shark0")

	// Removal while the link is down produces no further read error.
	ip("link", "set", "shark0", "down")
	time.Sleep(200 * time.Millisecond)
	ip("link", "del", "shark0")
	select {
	case err := <-singleDone:
		require.ErrorIs(t, err, pcap.NextErrorReadError)
		require.ErrorContains(t, err, "shark0")
	case <-time.After(5 * time.Second):
		t.Fatal("capture did not report the removed device")
	}
	time.Sleep(1200 * time.Millisecond)
	receives(both, "shark1")
	ip("link", "del", "shark1")
	select {
	case err := <-bothDone:
		require.ErrorContains(t, err, "shark0")
		require.ErrorContains(t, err, "shark1")
	case <-time.After(5 * time.Second):
		t.Fatal("capture did not end after losing every device")
	}
}
