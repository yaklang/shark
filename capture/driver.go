package capture

import (
	"fmt"
	"sync"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/pcap"
	"github.com/yaklang/shark/pcaputil"
)

// unlimitedOfflineSnaplen is used for BPF compilation when a pcapng interface
// records snaplen 0 (unlimited per the pcapng specification), since libpcap's
// pcap_compile rejects a zero snaplen.
const unlimitedOfflineSnaplen = 16 << 20

func init() {
	pcaputil.RegisterNativeCaptureDriver(nativeDriver{})
}

type nativeDriver struct{}

func (nativeDriver) OpenLive(iface string, opts pcaputil.NativeLiveOptions) (pcaputil.NativeCaptureHandle, error) {
	var (
		handler *pcap.Handle
		err     error
	)
	if opts.BufferSize > 0 {
		inactive, createErr := pcap.NewInactiveHandle(iface)
		if createErr != nil {
			return nil, fmt.Errorf("pcap create %s: %w", iface, createErr)
		}
		defer inactive.CleanUp()
		for _, setting := range []func() error{
			func() error { return inactive.SetSnapLen(int(opts.SnapLen)) },
			func() error { return inactive.SetPromisc(opts.Promisc) },
			func() error { return inactive.SetTimeout(opts.Timeout) },
			func() error { return inactive.SetBufferSize(opts.BufferSize) },
		} {
			if err := setting(); err != nil {
				return nil, fmt.Errorf("pcap configure %s: %w", iface, err)
			}
		}
		handler, err = inactive.Activate()
	} else {
		handler, err = pcap.OpenLive(iface, opts.SnapLen, opts.Promisc, opts.Timeout)
	}
	if err != nil {
		return nil, fmt.Errorf("pcap.OpenLive %s failed: %w", iface, err)
	}
	return &pcapHandleAdapter{handle: handler}, nil
}

func (nativeDriver) OpenOffline(filename string) (pcaputil.NativeCaptureHandle, error) {
	handler, err := pcap.OpenOffline(filename)
	if err != nil {
		return nil, fmt.Errorf("pcap.OpenOffline failed: %s", err)
	}
	return &pcapHandleAdapter{handle: handler, offline: true}, nil
}

func (nativeDriver) FindAllDevices() ([]pcaputil.CaptureDevice, error) {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return nil, err
	}
	out := make([]pcaputil.CaptureDevice, 0, len(devs))
	for _, dev := range devs {
		out = append(out, toCaptureDevice(dev))
	}
	return out, nil
}

func toCaptureDevice(dev pcap.Interface) pcaputil.CaptureDevice {
	out := pcaputil.CaptureDevice{
		Name:        dev.Name,
		Description: dev.Description,
		Flags:       dev.Flags,
		Addresses:   make([]pcaputil.CaptureDeviceAddress, 0, len(dev.Addresses)),
	}
	for _, addr := range dev.Addresses {
		out.Addresses = append(out.Addresses, pcaputil.CaptureDeviceAddress{
			IP:        addr.IP,
			Netmask:   append([]byte(nil), addr.Netmask...),
			Broadcast: addr.Broadaddr,
		})
	}
	return out
}

// pcapHandleAdapter adapts a native libpcap handle to pcaputil's pure-Go
// NativeCaptureHandle interface.
type pcapHandleAdapter struct {
	handle  *pcap.Handle
	offline bool
	bpfMu   sync.RWMutex
	bpf     *pcap.BPF
}

func mapPcapReadError(err error) error {
	if err == pcap.NextErrorTimeoutExpired {
		return pcaputil.ErrCaptureTimeout
	}
	if err == pcap.NextErrorReadError {
		return fmt.Errorf("%w: %w", pcaputil.ErrCaptureRead, err)
	}
	return err
}

func (a *pcapHandleAdapter) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	for {
		raw, ci, err := a.handle.ReadPacketData()
		err = mapPcapReadError(err)
		if err != nil {
			return raw, ci, err
		}
		a.bpfMu.RLock()
		bpf := a.bpf
		a.bpfMu.RUnlock()
		if bpf == nil || bpf.Matches(ci, raw) {
			return raw, ci, nil
		}
	}
}

func (a *pcapHandleAdapter) ZeroCopyReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	for {
		raw, ci, err := a.handle.ZeroCopyReadPacketData()
		err = mapPcapReadError(err)
		if err != nil {
			return raw, ci, err
		}
		a.bpfMu.RLock()
		bpf := a.bpf
		a.bpfMu.RUnlock()
		if bpf == nil || bpf.Matches(ci, raw) {
			return raw, ci, nil
		}
	}
}

func (a *pcapHandleAdapter) WritePacketData(data []byte) error {
	return a.handle.WritePacketData(data)
}

func (a *pcapHandleAdapter) LinkType() layers.LinkType {
	return a.handle.LinkType()
}

func (a *pcapHandleAdapter) SnapLen() int {
	return a.handle.SnapLen()
}

func (a *pcapHandleAdapter) SetBPFFilter(expr string) error {
	if a.offline && a.handle.SnapLen() == 0 {
		bpf, err := pcap.NewBPF(a.handle.LinkType(), unlimitedOfflineSnaplen, expr)
		if err != nil {
			return err
		}
		a.bpfMu.Lock()
		a.bpf = bpf
		a.bpfMu.Unlock()
		return nil
	}
	return a.handle.SetBPFFilter(expr)
}

func (a *pcapHandleAdapter) Error() error {
	return a.handle.Error()
}

func (a *pcapHandleAdapter) Close() {
	a.handle.Close()
}

func (a *pcapHandleAdapter) Resolution() gopacket.TimestampResolution {
	return a.handle.Resolution()
}

func (a *pcapHandleAdapter) Stats() (pcaputil.NativeCaptureStats, error) {
	stats, err := a.handle.Stats()
	if err != nil {
		return pcaputil.NativeCaptureStats{}, err
	}
	return pcaputil.NativeCaptureStats{
		PacketsReceived:  stats.PacketsReceived,
		PacketsDropped:   stats.PacketsDropped,
		PacketsIfDropped: stats.PacketsIfDropped,
	}, nil
}

var _ pcaputil.NativeCaptureHandle = (*pcapHandleAdapter)(nil)

type bpfAdapter struct{ bpf *pcap.BPF }

func (b *bpfAdapter) Matches(ci gopacket.CaptureInfo, data []byte) bool {
	return b.bpf != nil && b.bpf.Matches(ci, data)
}

func (nativeDriver) CompileBPF(link layers.LinkType, snaplen int, expr string) (pcaputil.NativeBPF, error) {
	if snaplen == 0 {
		snaplen = unlimitedOfflineSnaplen
	}
	bpf, err := pcap.NewBPF(link, snaplen, expr)
	if err != nil {
		return nil, err
	}
	return &bpfAdapter{bpf: bpf}, nil
}
