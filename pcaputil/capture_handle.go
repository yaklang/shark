package pcaputil

import (
	"runtime"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark/internal/codec"
	"github.com/yaklang/shark/internal/utils"
)

// PcapHandleWrapper adds packet numbering, evidence metadata and close safety
// around a driver-provided native capture handle. The concrete libpcap
// adapter lives in github.com/yaklang/shark/capture.
type PcapHandleWrapper struct {
	packetNumber atomic.Uint64
	device       string
	ifIndex      int
	handle       NativeCaptureHandle
	mutex        *sync.RWMutex
	isClose      bool
	isLoopback   bool
}

// WrapNativeHandle wraps a driver-provided handle. Callers normally obtain one
// through the capture package rather than constructing it directly.
func WrapNativeHandle(handle NativeCaptureHandle, isloop ...bool) *PcapHandleWrapper {
	isLoopback := false
	if len(isloop) > 0 {
		isLoopback = isloop[0]
	}
	return &PcapHandleWrapper{
		handle:     handle,
		mutex:      new(sync.RWMutex),
		isLoopback: isLoopback,
	}
}

func (w *PcapHandleWrapper) IsLoopback() bool {
	return w.isLoopback
}

func (w *PcapHandleWrapper) WritePacketData(data []byte) error {
	w.mutex.RLock()
	defer w.mutex.RUnlock()
	if w.isClose {
		return utils.Errorf("handle is closed")
	}
	return w.handle.WritePacketData(data)
}

func (w *PcapHandleWrapper) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	w.mutex.RLock()
	if w.isClose {
		w.mutex.RUnlock()
		return nil, gopacket.CaptureInfo{}, utils.Errorf("handle is closed")
	}
	handle := w.handle
	w.mutex.RUnlock()
	// libpcap's Handle serializes reads with Close internally. Holding the
	// wrapper lock during a blocking read prevents Close from setting its stop
	// flag, so cancelling an idle live capture can otherwise deadlock.
	raw, ci, err := handle.ReadPacketData()
	if err == nil {
		ci = w.numberCapture(ci)
	}
	return raw, ci, err
}

func (w *PcapHandleWrapper) Close() error {
	w.close()
	return nil
}

func (w *PcapHandleWrapper) close() {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	if w.isClose {
		return
	}
	w.handle.Close()
	w.isClose = true
}

func (w *PcapHandleWrapper) Error() error {
	w.mutex.RLock()
	closed := w.isClose
	handle := w.handle
	w.mutex.RUnlock()
	if closed {
		return utils.Error("handle is closed")
	}
	return nativeHandleError(handle)
}

func nativeHandleError(handle NativeCaptureHandle) error {
	var err error
	func() {
		defer func() {
			if panicError := recover(); panicError != nil {
				err = utils.Error("pcap handler get erro panic")
			}
		}()
		err = handle.Error()
	}()
	if err == nil {
		return nil
	}
	if runtime.GOOS == "windows" {
		errMsg := err.Error()
		if !utf8.ValidString(errMsg) {
			info, convertErr := codec.GB18030ToUtf8([]byte(errMsg))
			if convertErr != nil {
				return convertErr
			}
			return utils.Wrapf(utils.Error(string(info)), "pcap ifaceDevs")
		}
	}
	return err
}

func (w *PcapHandleWrapper) LinkType() layers.LinkType {
	return w.handle.LinkType()
}

func (w *PcapHandleWrapper) Resolution() gopacket.TimestampResolution {
	return w.handle.Resolution()
}

func (w *PcapHandleWrapper) SetBPFFilter(expr string) error {
	return w.handle.SetBPFFilter(expr)
}

func (w *PcapHandleWrapper) Stats() (NativeCaptureStats, error) {
	return w.handle.Stats()
}

func (w *PcapHandleWrapper) SnaLen() int {
	return w.handle.SnapLen()
}

func (w *PcapHandleWrapper) SnapLen() int {
	return w.handle.SnapLen()
}

func (w *PcapHandleWrapper) ZeroCopyReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	raw, ci, err := w.handle.ZeroCopyReadPacketData()
	if err == nil {
		ci = w.numberCapture(ci)
	}
	return raw, ci, err
}

// Native packet sources use the wrapper as their reader, including the shared
// daemon. Number successful records here so adding an observer does not remove
// source evidence; empty captured records count, failed reads and timeouts do not.
func (w *PcapHandleWrapper) numberCapture(ci gopacket.CaptureInfo) gopacket.CaptureInfo {
	number := w.packetNumber.Add(1)
	e := evidenceFrom(ci)
	if e.Ref.Number == 0 {
		e.Ref.Number = number
	}
	return withEvidence(ci, e)
}
