package pcaputil

import "time"

var _ StreamSession = (*binFlow)(nil)

func (f *binFlow) Frame(direction int, frame *TrafficFrame) {
	if f == nil || frame == nil {
		return
	}
	f.noteTCPProbeArrival(direction, frame.Timestamp)
	evidence := frame.Evidence()
	if len(evidence.Refs) > 0 {
		for _, ref := range evidence.Refs {
			f.contributeCaptured(direction, len(frame.Payload), ref, evidence)
		}
	} else {
		f.contributeCaptured(direction, len(frame.Payload), evidence.Ref, evidence)
	}
	if evidence.ByteSourceKind != "" {
		f.byteSource = evidence.ByteSourceKind
	}
	if len(evidence.CarrierLayers) > 0 {
		f.captureCarriers = append([]string(nil), evidence.CarrierLayers...)
	}
	for _, parent := range evidence.Parents {
		f.contributeCaptured(direction, len(frame.Payload), PacketReference{}, evidence, parent)
	}
	f.feed(direction, frame.Payload, frame.Timestamp)
}

func (f *binFlow) Incomplete(direction int, reason string, pendingBytes int, timestamp time.Time) {
	if f == nil {
		return
	}
	e := f.event(direction, nil, "incomplete", reason)
	e.Timestamp = timestamp
	e.Length = pendingBytes
	f.a.incomplete.Add(1)
	f.a.emit(e)
}

func (f *binFlow) Close(reason TrafficFlowCloseReason) {
	if f != nil {
		f.close(reason)
	}
}

func (f *binFlow) ApplicationProtocol() string {
	if f == nil {
		return ""
	}
	return f.protocol
}
