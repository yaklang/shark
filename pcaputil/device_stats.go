package pcaputil

import (
	"github.com/yaklang/shark/reassembly"
)

func recordDeviceStats(p *reassembly.TrafficPool, h *PcapHandleWrapper) {
	s := reassembly.TCPDeviceCaptureStats{Device: h.device}
	h.mutex.RLock()
	if h.isClose {
		s.Error = "handle closed before final statistics"
	} else {
		raw, err := h.handle.Stats()
		if err != nil {
			s.Error = err.Error()
		} else {
			s.Available = true
			s.Received = raw.PacketsReceived
			s.Dropped = raw.PacketsDropped
			s.InterfaceDropped = raw.PacketsIfDropped
		}
	}
	h.mutex.RUnlock()
	p.RecordDeviceStats(s)
}
