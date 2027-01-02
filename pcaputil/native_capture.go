package pcaputil

import (
	"errors"
	"net"
	"sync"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// ErrNativeCaptureUnavailable is returned when live or native-file capture is
// requested without a registered native driver. Importing
// github.com/yaklang/shark/capture registers the libpcap-backed driver while
// leaving this package free of CGO dependencies.
var ErrNativeCaptureUnavailable = errors.New("native pcap capture is unavailable: import github.com/yaklang/shark/capture")

// ErrCaptureTimeout reports a native capture read timeout.
var ErrCaptureTimeout = errors.New("native capture read timeout")

// ErrCaptureRead reports a failed native capture read that may recover, such as
// a brief link down. Drivers wrap it; any other read error ends a live capture.
var ErrCaptureRead = errors.New("native capture read error")

// NativeBlockForever preserves the libpcap "block forever" timeout convention.
const NativeBlockForever = -10 * time.Millisecond

// CaptureDeviceAddress is a driver-free view of one capture device address.
type CaptureDeviceAddress struct {
	IP        net.IP
	Netmask   net.IP
	Broadcast net.IP
}

// CaptureDevice is a driver-free view of one native capture device.
type CaptureDevice struct {
	Name        string
	Description string
	Addresses   []CaptureDeviceAddress
	Flags       uint32
}

// NativeLiveOptions configures one native live capture handle.
type NativeLiveOptions struct {
	SnapLen    int32
	Promisc    bool
	Timeout    time.Duration
	BufferSize int
}

// NativeCaptureStats is a driver-free view of native capture statistics.
type NativeCaptureStats struct {
	PacketsReceived  int
	PacketsDropped   int
	PacketsIfDropped int
}

// NativeCaptureHandle is the minimal pure-Go interface implemented by the
// optional capture package's libpcap handle adapter.
type NativeCaptureHandle interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	ZeroCopyReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	WritePacketData([]byte) error
	LinkType() layers.LinkType
	SnapLen() int
	SetBPFFilter(expr string) error
	Error() error
	Close()
	Resolution() gopacket.TimestampResolution
	Stats() (NativeCaptureStats, error)
}

// NativeBPF is a compiled classic BPF matcher provided by the native driver.
type NativeBPF interface {
	Matches(ci gopacket.CaptureInfo, data []byte) bool
}

// NativeBPFCompiler is implemented by native drivers that can compile classic
// BPF expressions through libpcap.
type NativeBPFCompiler interface {
	CompileBPF(link layers.LinkType, snaplen int, expr string) (NativeBPF, error)
}

// CompileNativeBPF compiles expr using the native driver when available and
// falls back to the pure-Go matcher otherwise.
func CompileNativeBPF(link layers.LinkType, snaplen int, expr string) (NativeBPF, error) {
	if driver, err := nativeCaptureDriver(); err == nil {
		if compiler, ok := driver.(NativeBPFCompiler); ok {
			return compiler.CompileBPF(link, snaplen, expr)
		}
	}
	return compileFallbackBPF(link, snaplen, expr)
}

// CompileBPF is an alias for CompileNativeBPF.
func CompileBPF(link layers.LinkType, snaplen int, expr string) (NativeBPF, error) {
	return CompileNativeBPF(link, snaplen, expr)
}

// NativeCaptureDriver is implemented by github.com/yaklang/shark/capture and
// registered from that package's init function.
type NativeCaptureDriver interface {
	OpenLive(iface string, opts NativeLiveOptions) (NativeCaptureHandle, error)
	OpenOffline(filename string) (NativeCaptureHandle, error)
	FindAllDevices() ([]CaptureDevice, error)
}

var nativeCaptureDriverRegistry struct {
	mu     sync.RWMutex
	driver NativeCaptureDriver
}

// RegisterNativeCaptureDriver installs the native capture implementation.
// It is intended for github.com/yaklang/shark/capture.
func RegisterNativeCaptureDriver(driver NativeCaptureDriver) {
	nativeCaptureDriverRegistry.mu.Lock()
	nativeCaptureDriverRegistry.driver = driver
	nativeCaptureDriverRegistry.mu.Unlock()
}

func nativeCaptureDriver() (NativeCaptureDriver, error) {
	nativeCaptureDriverRegistry.mu.RLock()
	driver := nativeCaptureDriverRegistry.driver
	nativeCaptureDriverRegistry.mu.RUnlock()
	if driver == nil {
		return nil, ErrNativeCaptureUnavailable
	}
	return driver, nil
}

func nativeCaptureAvailable() bool {
	_, err := nativeCaptureDriver()
	return err == nil
}

func findNativeDevices() ([]CaptureDevice, error) {
	driver, err := nativeCaptureDriver()
	if err != nil {
		return nil, err
	}
	return driver.FindAllDevices()
}

func openNativeOffline(filename string) (*PcapHandleWrapper, error) {
	driver, err := nativeCaptureDriver()
	if err != nil {
		return nil, err
	}
	handle, err := driver.OpenOffline(filename)
	if err != nil {
		return nil, err
	}
	return WrapNativeHandle(handle), nil
}

func openNativeLive(iface string, opts NativeLiveOptions, isloop bool) (*PcapHandleWrapper, error) {
	driver, err := nativeCaptureDriver()
	if err != nil {
		return nil, err
	}
	handle, err := driver.OpenLive(iface, opts)
	if err != nil {
		return nil, err
	}
	return WrapNativeHandle(handle, isloop), nil
}
