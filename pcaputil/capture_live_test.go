package pcaputil

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/internal/utils"
)

func liveTestReader(read func() (gopacket.Packet, error)) *livePacketReader {
	return &livePacketReader{read: read, liveErrorPolicy: liveTestPolicy()}
}

func liveTestPolicy() liveErrorPolicy {
	return liveErrorPolicy{device: func() liveDeviceState { return liveDeviceUp }, retry: time.Millisecond, limit: 100 * time.Millisecond, poll: 20 * time.Millisecond}
}

func TestLiveReaderRecoversAfterInterruption(t *testing.T) {
	packet := gopacket.NewPacket(make([]byte, 60), layers.LayerTypeEthernet, gopacket.Lazy)
	interrupted := func(n int) (steps []error) {
		for range n {
			steps = append(steps, ErrCaptureRead)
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
		{"idle-timeouts-between-errors", []error{nil, ErrCaptureRead, ErrCaptureTimeout, ErrCaptureRead, nil, io.EOF}},
		{"blocked-reads-between-errors", []error{nil, ErrCaptureRead, idle, ErrCaptureRead, idle, ErrCaptureRead, nil, io.EOF}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := tc.steps
			r := liveTestReader(func() (gopacket.Packet, error) {
				if steps[0] == idle {
					time.Sleep(120 * time.Millisecond) // longer than the limit
					steps = steps[1:]
				}
				err := steps[0]
				steps = steps[1:]
				if err != nil {
					return nil, err
				}
				return packet, nil
			})
			if !slices.Contains(tc.steps, idle) {
				r.limit = time.Minute // a loaded machine must not reach it
			}
			packets := 0
			require.NoError(t, r.run(context.Background(), func(gopacket.Packet) { packets++ }))
			require.Equal(t, 2, packets)
		})
	}
}

func TestLiveReaderReportsPersistentErrors(t *testing.T) {
	for _, delay := range []time.Duration{0, 30 * time.Millisecond} { // the second exceeds the poll interval
		t.Run(delay.String(), func(t *testing.T) {
			r := liveTestReader(func() (gopacket.Packet, error) { time.Sleep(delay); return nil, ErrCaptureRead })
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			start := time.Now()
			require.ErrorIs(t, r.run(ctx, func(gopacket.Packet) {}), ErrCaptureRead)
			require.GreaterOrEqual(t, time.Since(start), r.limit)
		})
	}
}

func TestReadFailuresLimit(t *testing.T) {
	policy := liveErrorPolicy{limit: 10 * time.Second, poll: time.Second}
	for _, tc := range []struct {
		name      string
		read, gap time.Duration // length of each failed read, and the pause after it
		ends      int           // number of the failure that ends capture, 0 for none
	}{
		{"short pauses", 0, 500 * time.Millisecond, 21},
		{"pauses longer than the poll interval", 0, 2 * time.Second, 6},
		{"slow failures", 2 * time.Second, 0, 6},
		{"idle reads without a timeout", time.Minute, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var f readFailures
			now, ended := time.Unix(100, 0), 0
			for i := 1; i <= 30 && ended == 0; i++ {
				began := now
				now = now.Add(tc.read)
				if f.add(&policy, ErrCaptureRead, began, now) {
					ended = i
				}
				now = now.Add(tc.gap)
			}
			require.Equal(t, tc.ends, ended)
		})
	}
}

type readErrorHandle struct {
	NativeCaptureHandle
	detail error
}

func (h readErrorHandle) Error() error { return h.detail }

func TestDescribeReadErrorWithoutDetail(t *testing.T) {
	for _, detail := range []error{nil, errors.New("")} {
		h := WrapNativeHandle(readErrorHandle{detail: detail})
		require.EqualError(t, h.describeReadError(ErrCaptureRead), ErrCaptureRead.Error())
		h.device = "eth0"
		require.EqualError(t, h.describeReadError(ErrCaptureRead), "read device eth0: "+ErrCaptureRead.Error())
	}
}

func TestLiveReaderReportsRemovedDevice(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	var reads atomic.Int32
	r := liveTestReader(func() (gopacket.Packet, error) {
		if reads.Add(1) > 1 {
			<-release // a removed device reports one error and then stays silent
		}
		return nil, ErrCaptureRead
	})
	r.device = func() liveDeviceState { return liveDeviceGone }
	require.ErrorIs(t, r.run(context.Background(), func(gopacket.Packet) {}), ErrCaptureRead)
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
	err = _open(conf, ctx, handle)
	require.ErrorIs(t, err, ErrCaptureRead)
	require.ErrorContains(t, err, "truncated")
}

func TestLiveReaderStopsWatchingWorkingDevice(t *testing.T) {
	packet := gopacket.NewPacket(make([]byte, 60), layers.LayerTypeEthernet, gopacket.Lazy)
	release := make(chan struct{})
	defer close(release)
	var reads, checks atomic.Int32
	r := liveTestReader(func() (gopacket.Packet, error) {
		switch reads.Add(1) {
		case 1:
			return nil, ErrCaptureRead
		case 2:
			return packet, nil // may have been captured before the failure
		}
		<-release
		return nil, io.EOF
	})
	r.device = func() liveDeviceState {
		if checks.Add(1) < 3 {
			return liveDeviceDown
		}
		return liveDeviceUp
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	require.NoError(t, r.run(ctx, func(gopacket.Packet) {}))
	require.EqualValues(t, 3, checks.Load())
}

// Protocol analysis, TCP workers, capture writers and native buffers read
// through readLiveWorkerPackets instead of livePacketReader.
func TestLiveWorkerReadErrors(t *testing.T) {
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 514}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	raw := m1Serialize(t, ip, udp, gopacket.Payload("<34>1 2003-10-11T22:14:15.003Z host app - - - ok"))
	first := fmt.Errorf("first: %w", ErrCaptureRead)
	second := fmt.Errorf("second: %w", ErrCaptureRead)
	timeout := ErrCaptureTimeout
	up, down, gone := liveDeviceUp, liveDeviceDown, liveDeviceGone
	for _, tc := range []struct {
		name    string
		steps   []error           // the last one repeats
		states  []liveDeviceState // the last one repeats
		packets int
		checks  int           // expected number of device checks, if not zero
		delay   time.Duration // length of each read
		want    error
		detail  string
	}{
		{name: "recovers", steps: []error{nil, first, timeout, first, nil, io.EOF}, states: []liveDeviceState{up}, packets: 2},
		{name: "keeps failing", steps: []error{nil, first}, states: []liveDeviceState{down}, packets: 1, want: first},
		{name: "keeps failing slowly", steps: []error{nil, first}, states: []liveDeviceState{down}, packets: 1, delay: 30 * time.Millisecond, want: first},
		{name: "device removed", steps: []error{nil, first, timeout}, states: []liveDeviceState{down, gone}, packets: 1, checks: 2, want: first, detail: "device is gone"},
		{name: "device removed after a buffered packet", steps: []error{first, nil, timeout}, states: []liveDeviceState{down, gone}, packets: 1, checks: 2, want: first, detail: "device is gone"},
		{name: "device up again", steps: []error{first, timeout}, states: []liveDeviceState{down, up, gone}, checks: 2},
		{name: "not a read error", steps: []error{nil, io.ErrClosedPipe}, states: []liveDeviceState{up}, packets: 1, want: io.ErrClosedPipe},
		{name: "input ends after a failure", steps: []error{first, second, io.EOF}, states: []liveDeviceState{up}, want: second},
	} {
		for _, private := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/private=%v", tc.name, private), func(t *testing.T) {
				var events atomic.Int32
				opts := []CaptureOption{WithOnProtocolMessage(func(*ProtocolEvent) { events.Add(1) })}
				if !private {
					opts = append(opts, WithEveryPacket(func(gopacket.Packet) {}))
				}
				a, err := NewPacketAnalyzer(opts...)
				require.NoError(t, err)
				require.True(t, a.conf.requiresExclusiveHandle())
				steps, states, checks := tc.steps, tc.states, 0
				policy := liveTestPolicy()
				policy.device = func() liveDeviceState {
					checks++
					state := states[0]
					if len(states) > 1 {
						states = states[1:]
					}
					return state
				}
				limit := 400 * time.Millisecond
				if tc.want != nil {
					limit = 10 * time.Second // the error ends the capture
				}
				ctx, cancel := context.WithTimeout(context.Background(), limit)
				defer cancel()
				err = readLiveWorkerPackets(a.conf, ctx, func() ([]byte, gopacket.CaptureInfo, error) {
					time.Sleep(tc.delay)
					step := steps[0]
					if len(steps) > 1 {
						steps = steps[1:]
					}
					if step == timeout {
						time.Sleep(time.Millisecond)
					}
					if step != nil {
						return nil, gopacket.CaptureInfo{}, step
					}
					return raw, gopacket.CaptureInfo{Timestamp: time.Unix(1, 0), CaptureLength: len(raw), Length: len(raw)}, nil
				}, layers.LinkTypeRaw, private, policy)
				if tc.want == nil {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, tc.want)
					require.ErrorContains(t, err, tc.detail)
				}
				if tc.checks > 0 {
					require.Equal(t, tc.checks, checks)
				}
				require.NoError(t, a.Close())
				require.EqualValues(t, tc.packets, events.Load())
			})
		}
	}
}

type timeoutDriver struct {
	NativeCaptureDriver
	timeout time.Duration
}

func (d *timeoutDriver) OpenLive(_ string, opts NativeLiveOptions) (NativeCaptureHandle, error) {
	d.timeout = opts.Timeout
	return nil, io.ErrClosedPipe
}

// Only a positive timeout lets a silent read return, so that close can finish.
func TestLiveHandlesUseFiniteReadTimeout(t *testing.T) {
	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	var device CaptureDevice
	for _, i := range interfaces {
		if i.Flags&net.FlagLoopback == 0 {
			continue
		}
		addrs, err := i.Addrs()
		require.NoError(t, err)
		device = CaptureDevice{Name: i.Name}
		for _, addr := range addrs {
			device.Addresses = append(device.Addresses, CaptureDeviceAddress{IP: addr.(*net.IPNet).IP})
		}
		break
	}
	if len(device.Addresses) == 0 || runtime.GOOS == "windows" {
		t.Skip("needs a loopback interface with an address")
	}
	original, err := nativeCaptureDriver()
	require.NoError(t, err)
	devices := cachedFindAllDevs
	t.Cleanup(func() {
		cachedFindAllDevs = devices
		RegisterNativeCaptureDriver(original)
	})
	cachedFindAllDevs = func() ([]CaptureDevice, error) { return []CaptureDevice{device}, nil }
	for _, cached := range []bool{false, true} {
		driver := &timeoutDriver{NativeCaptureDriver: original}
		RegisterNativeCaptureDriver(driver)
		conf := NewDefaultConfig()
		conf.EnableCache = cached
		_, _, err := getInterfaceHandlerFromConfig(device.Name, conf)
		require.ErrorIs(t, err, io.ErrClosedPipe)
		require.Positive(t, driver.timeout, "cached=%v", cached)
	}
}

// Opt in inside a disposable network namespace, for example:
// PCAPX_LIVE_TEST_NETNS=1 unshare -Urn go test ./pcaputil -run TestLiveCaptureLink
func TestLiveCaptureLinkDownAndRemoval(t *testing.T) {
	if os.Getenv("PCAPX_LIVE_TEST_NETNS") == "" || runtime.GOOS != "linux" {
		t.Skip("set PCAPX_LIVE_TEST_NETNS inside a disposable network namespace")
	}
	t.Run("shared", func(t *testing.T) { testLiveCaptureLinkDownAndRemoval(t, false) })
	t.Run("exclusive", func(t *testing.T) {
		testLiveCaptureLinkDownAndRemoval(t, true, WithOnProtocolMessage(func(*ProtocolEvent) {}))
	})
}

func testLiveCaptureLinkDownAndRemoval(t *testing.T, exclusive bool, options ...CaptureOption) {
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
	cachedFindAllDevs = utils.CacheFunc(60, findNativeDevices)
	t.Cleanup(func() { cachedFindAllDevs = devices })
	start := func(devices ...string) (*atomic.Int64, chan error) {
		packets, done := new(atomic.Int64), make(chan error, 1)
		ctx, cancel := context.WithCancel(context.Background())
		finished := make(chan struct{})
		t.Cleanup(func() { cancel(); <-finished })
		go func() {
			defer close(finished)
			done <- Start(append(options[:len(options):len(options)], WithContext(ctx), WithDevice(devices...), WithEveryPacket(func(gopacket.Packet) { packets.Add(1) }))...)
		}()
		return packets, done
	}
	send := func(name string) {
		h, err := OpenIfaceLive(name, WithSnapLen(65535))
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
		require.ErrorIs(t, err, ErrCaptureRead)
		require.ErrorContains(t, err, "shark0")
	case <-time.After(5 * time.Second):
		t.Fatal("capture did not report the removed device")
	}
	if exclusive {
		// Losing one device ends a capture that owns its handles.
		select {
		case err := <-bothDone:
			require.ErrorIs(t, err, ErrCaptureRead)
			require.ErrorContains(t, err, "shark0")
		case <-time.After(5 * time.Second):
			t.Fatal("capture did not report the removed device")
		}
		ip("link", "del", "shark1")
		return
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
