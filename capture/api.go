package capture

import (
	"fmt"
	"net"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/pcap"
	"github.com/yaklang/shark/internal/netutil"
	"github.com/yaklang/shark/pcaputil"
)

// Type aliases expose the native libpcap surface without making other
// packages import github.com/yaklang/pcap directly.
type Handle = pcap.Handle
type BPF = pcap.BPF
type Interface = pcap.Interface
type InterfaceAddress = pcap.InterfaceAddress
type BPFInstruction = pcap.BPFInstruction
type Datalink = pcap.Datalink
type Direction = pcap.Direction
type Stats = pcap.Stats
type PcapHandleWrapper = pcaputil.PcapHandleWrapper

var ErrTimeout = pcaputil.ErrCaptureTimeout

func NextErrorTimeoutExpired(err error) bool { return err == pcaputil.ErrCaptureTimeout }

// Start starts capture using the registered native driver when the options
// require a native handle. Offline replay without native options stays on the
// pure-Go path inside pcaputil.
func Start(opts ...pcaputil.CaptureOption) error { return pcaputil.Start(opts...) }

// Sniff starts a live capture on iface using the shared pcaputil pipeline.
func Sniff(iface string, opts ...pcaputil.CaptureOption) error { return pcaputil.Sniff(iface, opts...) }

// OpenPcapFile replays a capture file using the shared pcaputil pipeline.
func OpenPcapFile(filename string, opts ...pcaputil.CaptureOption) error {
	return pcaputil.OpenPcapFile(filename, opts...)
}

// ListDevices enumerates native capture devices.
func ListDevices() ([]pcap.Interface, error) { return pcap.FindAllDevs() }

// AllDevices returns pointers to all capture devices.
func AllDevices() []*pcap.Interface {
	ifs, err := pcap.FindAllDevs()
	if err != nil {
		return nil
	}
	out := make([]*pcap.Interface, 0, len(ifs))
	for i := range ifs {
		dev := ifs[i]
		out = append(out, &dev)
	}
	return out
}

// OpenFile opens a capture file through libpcap.
func OpenFile(filename string) (*pcap.Handle, error) {
	handler, err := pcap.OpenOffline(filename)
	if err != nil {
		return nil, fmt.Errorf("pcap.OpenOffline failed: %s", err)
	}
	return handler, nil
}

type OpenIfaceLiveOptions struct {
	SnapLen    int32
	Promisc    bool
	Timeout    time.Duration
	BufferSize int
}

type LiveConfig func(*OpenIfaceLiveOptions)

func DefaultOpenIfaceLiveOptions() []LiveConfig {
	return []LiveConfig{
		WithSnapLen(65535),
		WithPromisc(true),
		WithTimeout(pcap.BlockForever),
	}
}

func WithSnapLen(snapLen int32) LiveConfig {
	return func(options *OpenIfaceLiveOptions) {
		if snapLen == 0 {
			options.SnapLen = 65535
		} else {
			options.SnapLen = snapLen
		}
	}
}

func WithPromisc(promisc bool) LiveConfig {
	return func(options *OpenIfaceLiveOptions) { options.Promisc = promisc }
}

func WithTimeout(timeout time.Duration) LiveConfig {
	return func(options *OpenIfaceLiveOptions) {
		if timeout == 0 {
			options.Timeout = pcap.BlockForever
		}
		options.Timeout = timeout
	}
}

// OpenIfaceLive opens a live libpcap handle with the supplied options.
func OpenIfaceLive(iface string, opts ...LiveConfig) (*pcap.Handle, error) {
	options := &OpenIfaceLiveOptions{}
	for _, opt := range opts {
		if opt != nil {
			opt(options)
		}
	}
	var (
		handler *pcap.Handle
		err     error
	)
	if options.BufferSize > 0 {
		inactive, createErr := pcap.NewInactiveHandle(iface)
		if createErr != nil {
			return nil, fmt.Errorf("pcap create %s: %w", iface, createErr)
		}
		defer inactive.CleanUp()
		for _, setting := range []func() error{
			func() error { return inactive.SetSnapLen(int(options.SnapLen)) },
			func() error { return inactive.SetPromisc(options.Promisc) },
			func() error { return inactive.SetTimeout(options.Timeout) },
			func() error { return inactive.SetBufferSize(options.BufferSize) },
		} {
			if err := setting(); err != nil {
				return nil, fmt.Errorf("pcap configure %s: %w", iface, err)
			}
		}
		handler, err = inactive.Activate()
	} else {
		handler, err = pcap.OpenLive(iface, options.SnapLen, options.Promisc, options.Timeout)
	}
	if err != nil {
		return nil, fmt.Errorf("pcap.OpenLive %s failed: %w", iface, err)
	}
	return handler, nil
}

// WrapPcapHandle wraps a libpcap handle with pcaputil's packet numbering and
// evidence metadata.
func WrapPcapHandle(handle *pcap.Handle, isloop ...bool) *pcaputil.PcapHandleWrapper {
	return pcaputil.WrapNativeHandle(&pcapHandleAdapter{handle: handle}, isloop...)
}

// PcapInterfaceEqNetInterface compares a capture device with a Go interface.
func PcapInterfaceEqNetInterface(piface pcap.Interface, iface *net.Interface) bool {
	return pcaputil.CaptureDeviceMatchesNetInterface(toCaptureDevice(piface), iface)
}

func IfaceNameToPcapIfaceName(name string) (string, error) {
	return pcaputil.IfaceNameToPcapIfaceName(name)
}

func PcapIfaceNameToNetInterface(ifaceName string) (*net.Interface, error) {
	return pcaputil.PcapIfaceNameToNetInterface(ifaceName)
}

func GetLoopBackNetInterface() (*net.Interface, error) {
	return pcaputil.GetLoopBackNetInterface()
}

func GetPcapInterfaceByIndex(i int) (*pcap.Interface, error) {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return nil, fmt.Errorf("find pcap dev failed: %s", err)
	}
	if i < 0 || i >= len(devs) {
		return nil, fmt.Errorf("index out of range: %d", i)
	}
	return &devs[i], nil
}

func GetPublicInternetPcapHandler() (*pcap.Handle, error) {
	iface, err := netutil.DefaultInterface()
	if err != nil {
		return nil, err
	}
	ifaceName, err := pcaputil.IfaceNameToPcapIfaceName(iface.Name)
	if err != nil {
		return nil, err
	}
	return OpenIfaceLive(ifaceName)
}

// NewBPF compiles a classic BPF program using libpcap.
func NewBPF(link layers.LinkType, snaplen int, expr string) (*pcap.BPF, error) {
	return pcap.NewBPF(link, snaplen, expr)
}

// WIN_DEV_LOOP mirrors the pcaputil Windows loopback device name.
const WIN_DEV_LOOP = pcaputil.WIN_DEV_LOOP
