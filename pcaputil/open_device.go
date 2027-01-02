package pcaputil

import (
	"fmt"
	"net"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/yaklang/shark/internal/log"
	"github.com/yaklang/shark/internal/netutil"
	"github.com/yaklang/shark/internal/utils"
)

const WIN_DEV_LOOP = `\Device\NPF_Loopback`

// CaptureDeviceMatchesNetInterface compares a driver-free capture device with
// a Go network interface by address set.
func CaptureDeviceMatchesNetInterface(piface CaptureDevice, iface *net.Interface) bool {
	if iface == nil {
		return false
	}
	// On Windows the loopback capture device may have no address until Npcap
	// is configured. Treat it as the standard loopback addresses.
	if piface.Name == WIN_DEV_LOOP && len(piface.Addresses) == 0 {
		piface.Addresses = append(piface.Addresses,
			CaptureDeviceAddress{IP: net.IPv4(127, 0, 0, 1)},
			CaptureDeviceAddress{IP: net.IPv6loopback},
		)
	}

	addrs, err := iface.Addrs()
	if err != nil {
		log.Errorf("fetch iface[%v] addrs failed: %s", iface.Name, err)
		return false
	}

	var pIfaceAddrs []string
	var ifaceAddrs []string
	for _, addr := range piface.Addresses {
		if addr.IP != nil {
			pIfaceAddrs = append(pIfaceAddrs, addr.IP.String())
		}
	}
	for _, addr := range addrs {
		ipValue, _, err := net.ParseCIDR(addr.String())
		if err != nil {
			continue
		}
		ifaceAddrs = append(ifaceAddrs, ipValue.String())
	}
	if pIfaceAddrs == nil || ifaceAddrs == nil {
		log.Debugf("no iIfaceAddrs[pcap:%v] or ifaceAddrs[net:%v]", piface.Name, iface.Name)
		return false
	}
	sort.Strings(pIfaceAddrs)
	sort.Strings(ifaceAddrs)
	return slices.Equal(pIfaceAddrs, ifaceAddrs)
}

// PcapInterfaceEqNetInterface is retained as a driver-free alias.
func PcapInterfaceEqNetInterface(piface CaptureDevice, iface *net.Interface) bool {
	return CaptureDeviceMatchesNetInterface(piface, iface)
}

type ConvertIfaceNameError struct {
	name string
}

func (e *ConvertIfaceNameError) Error() string {
	return fmt.Sprintf("convert iface name failed: %s", e.name)
}

func NewConvertIfaceNameError(name string) *ConvertIfaceNameError {
	return &ConvertIfaceNameError{name: name}
}

var cachedFindAllDevs = utils.CacheFunc(60, findNativeDevices)

func IfaceNameToPcapIfaceName(name string) (string, error) {
	devs, err := cachedFindAllDevs()
	if err != nil {
		return "", utils.Errorf("find pcap dev failed: %s", err)
	}
	for _, dev := range devs {
		if dev.Name == name {
			return name, nil
		}
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return "", utils.Errorf("fetch net.Interface failed: %s", err)
	}
	for _, dev := range devs {
		if CaptureDeviceMatchesNetInterface(dev, iface) {
			return dev.Name, nil
		}
	}
	if runtime.GOOS == "windows" {
		return deviceNameToPcapGuidWindows(name)
	}
	return "", NewConvertIfaceNameError(name)
}

func PcapIfaceNameToNetInterface(ifaceName string) (*net.Interface, error) {
	devs, err := cachedFindAllDevs()
	if err != nil {
		return nil, utils.Errorf("find pcap dev failed: %s", err)
	}
	for _, dev := range devs {
		if dev.Name != ifaceName {
			continue
		}
		if runtime.GOOS == "windows" {
			var ifaceIP string
			if len(dev.Addresses) == 0 {
				if dev.Name == WIN_DEV_LOOP {
					ifaceIP = net.IPv4(127, 0, 0, 1).String()
				}
			} else {
				ifaceIP = dev.Addresses[0].IP.String()
			}
			if ifaceIP == "" {
				return nil, utils.Errorf("no iface ip found: %s", ifaceName)
			}
			iface, err := netutil.FindInterfaceByIP(ifaceIP)
			if err != nil {
				return nil, utils.Errorf("fetch net.Interface failed: %s", err)
			}
			if CaptureDeviceMatchesNetInterface(dev, &iface) {
				return &iface, nil
			}
		} else {
			iface, err := net.InterfaceByName(dev.Name)
			if err != nil {
				return nil, utils.Errorf("fetch net.Interface failed: %s", err)
			}
			if CaptureDeviceMatchesNetInterface(dev, iface) {
				return iface, nil
			}
		}
	}
	return nil, utils.Errorf("no iface found: %s", ifaceName)
}

// ListDevices enumerates capture devices through the optional native driver.
func ListDevices() ([]CaptureDevice, error) { return findNativeDevices() }

// AllDevices returns pointers to all capture devices.
func AllDevices() []*CaptureDevice {
	ifs, err := findNativeDevices()
	if err != nil {
		log.Errorf("find pcap dev failed: %s", err)
		return nil
	}
	out := make([]*CaptureDevice, 0, len(ifs))
	for i := range ifs {
		dev := ifs[i]
		out = append(out, &dev)
	}
	return out
}

func GetLoopBackNetInterface() (*net.Interface, error) {
	var localIfaceName string
	for _, d := range AllDevices() {
		utils.Debug(func() {
			log.Debugf("\nDEVICE: %v\nDESC: %v\nFLAGS: %v\n", d.Name, d.Description, net.Flags(d.Flags).String())
		})
		for _, addr := range d.Addresses {
			if addr.IP != nil && addr.IP.IsLoopback() {
				localIfaceName = d.Name
				log.Debugf("fetch loopback by addr: %v", d.Name)
				break
			}
		}
		if localIfaceName != "" {
			break
		}
		if strings.Contains(strings.ToLower(d.Description), "adapter for loopback traffic capture") {
			log.Infof("found loopback by desc: %v", d.Name)
			localIfaceName = d.Name
			break
		}
		if net.Flags(uint(d.Flags))&net.FlagLoopback == 1 {
			log.Infof("found loopback by flag: %v", d.Name)
			localIfaceName = d.Name
			break
		}
	}
	if localIfaceName == "" {
		return nil, utils.Errorf("no loopback interface found")
	}
	return PcapIfaceNameToNetInterface(localIfaceName)
}

func GetPcapInterfaceByIndex(i int) (*CaptureDevice, error) {
	devs, err := cachedFindAllDevs()
	if err != nil {
		return nil, utils.Errorf("find pcap dev failed: %s", err)
	}
	if i < 0 || i >= len(devs) {
		return nil, utils.Errorf("index out of range: %d", i)
	}
	dev := devs[i]
	return &dev, nil
}

func GetPublicInternetPcapHandler() (*PcapHandleWrapper, error) {
	iface, err := netutil.DefaultInterface()
	if err != nil {
		return nil, err
	}
	ifaceName, err := IfaceNameToPcapIfaceName(iface.Name)
	if err != nil {
		return nil, err
	}
	return OpenIfaceLive(ifaceName)
}

// OpenFile opens an offline capture through the optional native driver.
func OpenFile(filename string) (*PcapHandleWrapper, error) {
	return openNativeOffline(filename)
}

// OpenNativeOffline opens an offline capture through the native driver. It is
// the driver-free pcaputil entry used by the capture package.
func OpenNativeOffline(filename string) (*PcapHandleWrapper, error) {
	return openNativeOffline(filename)
}

type OpenIfaceLiveOptions struct {
	SnapLen    int32
	Promisc    bool
	Timeout    time.Duration
	BufferSize int
}

func DefaultOpenIfaceLiveOptions() []LiveConfig {
	return []LiveConfig{
		WithSnapLen(65535),
		WithPromisc(true),
		WithTimeout(NativeBlockForever),
	}
}

type LiveConfig func(*OpenIfaceLiveOptions)

func WithSnapLen(snapLen int32) LiveConfig {
	return func(options *OpenIfaceLiveOptions) {
		if snapLen == 0 {
			snapLen = 65535
		}
		options.SnapLen = snapLen
	}
}

func WithPromisc(promisc bool) LiveConfig {
	return func(options *OpenIfaceLiveOptions) {
		options.Promisc = promisc
	}
}

func WithTimeout(timeout time.Duration) LiveConfig {
	return func(options *OpenIfaceLiveOptions) {
		if timeout == 0 {
			timeout = NativeBlockForever
		}
		options.Timeout = timeout
	}
}

func OpenIfaceLive(iface string, opts ...LiveConfig) (*PcapHandleWrapper, error) {
	options := &OpenIfaceLiveOptions{}
	for _, opt := range opts {
		if opt != nil {
			opt(options)
		}
	}
	if options.Timeout == 0 {
		options.Timeout = NativeBlockForever
	}
	return openNativeLive(iface, NativeLiveOptions{
		SnapLen:    options.SnapLen,
		Promisc:    options.Promisc,
		Timeout:    options.Timeout,
		BufferSize: options.BufferSize,
	}, false)
}

var _ = gopacket.CaptureInfo{}
