package reassembly

import (
	"fmt"
	"time"
)

// TCPReassemblyOptions controls passive TCP reassembly. Zero limits select the
// defaults. Limits close the affected flow with reason "resource-limit"; gaps
// are never silently concatenated. Limits apply to captured TCP payload bytes.
type TCPReassemblyOptions struct {
	// Source policy is set by the capture API, never inferred from timestamps.
	captureReplay     bool
	disableIdleExpiry bool
	// Stream emits ordered data through the arrived callback without retaining
	// a readable copy of the stream. Reassembled callbacks receive chunks of at
	// most MaxFrameBytes. Read/GetBuffer return EOF in this mode. Consumers may
	// retain callback frames; their memory is then owned by the consumer.
	// AllowIncomplete retains delivered bytes and diagnostics instead of
	// failing an offline replay on gaps/invalid segments/resource limits.
	// Missing bytes are never concatenated; callers must inspect flow status.
	AllowIncomplete         bool
	Stream                  bool
	MaxFrameBytes           int
	MaxPendingBytes         int
	MaxPendingSegments      int
	MaxTotalPendingBytes    int
	MaxTotalPendingSegments int
	MaxFlows                int
	// IdleTimeout is a resource limit, not proof that a peer closed TCP.
	// Zero uses 30 seconds of wall-clock inactivity for live capture. Offline
	// replay defaults to EOF/control/capacity retirement instead; an explicit
	// positive timeout there uses captured timestamps within each capture domain.
	IdleTimeout time.Duration
	// Maximum forward sequence distance, including payload. Keeping every
	// pending interval within half the sequence space makes wrap comparisons
	// transitive. Far-future segments are rejected without advancing the flow.
	MaxSequenceGap int
	// Workers > 1 enables asynchronous ingestion with concurrent callbacks
	// across flows. Each bidirectional flow stays ordered on one worker.
	Workers             int
	WorkerQueueDepth    int
	WorkerBatchPackets  int
	WorkerBatchBytes    int
	WorkerFlushInterval time.Duration
}

func (o TCPReassemblyOptions) Normalized() (TCPReassemblyOptions, error) {
	if o.MaxSequenceGap < 0 || uint64(o.MaxSequenceGap) >= 1<<31 {
		return o, fmt.Errorf("TCP sequence gap must be positive and less than 2^31")
	}
	if o.MaxSequenceGap == 0 {
		o.MaxSequenceGap = 64 << 20
	}
	if o.Workers < 0 || o.Workers > 64 || o.WorkerQueueDepth < 0 || o.WorkerQueueDepth > 64 || o.WorkerBatchPackets < 0 || o.WorkerBatchPackets > 4096 || o.WorkerBatchBytes < 0 || o.WorkerBatchBytes > 16<<20 || o.WorkerFlushInterval < 0 {
		return o, fmt.Errorf("invalid TCP worker limits (workers <= 64, queue depth <= 64, batch packets <= 4096, batch bytes <= 16 MiB)")
	}
	if o.Workers == 0 {
		o.Workers = 1
	}
	if o.WorkerQueueDepth == 0 {
		o.WorkerQueueDepth = 2
	}
	if o.WorkerBatchPackets == 0 {
		o.WorkerBatchPackets = 256
	}
	if o.WorkerBatchBytes == 0 {
		o.WorkerBatchBytes = 256 << 10
	}
	if o.WorkerFlushInterval == 0 {
		o.WorkerFlushInterval = time.Millisecond
	}
	if o.MaxFrameBytes < 0 || o.MaxPendingBytes < 0 || o.MaxPendingSegments < 0 || o.MaxTotalPendingBytes < 0 || o.MaxTotalPendingSegments < 0 || o.MaxFlows < 0 || o.IdleTimeout < 0 {
		return o, fmt.Errorf("TCP reassembly limits must not be negative")
	}
	if o.MaxFrameBytes == 0 {
		o.MaxFrameBytes = 64 << 10
	}
	if o.MaxPendingBytes == 0 {
		o.MaxPendingBytes = 8 << 20
	}
	if o.MaxPendingSegments == 0 {
		o.MaxPendingSegments = 8192
	}
	if o.MaxTotalPendingBytes == 0 {
		o.MaxTotalPendingBytes = 64 << 20
	}
	if o.MaxTotalPendingSegments == 0 {
		o.MaxTotalPendingSegments = 65536
	}
	if o.MaxFlows == 0 {
		o.MaxFlows = 65536
	}
	if o.IdleTimeout == 0 {
		o.IdleTimeout = 30 * time.Second
	}
	return o, nil
}

func (o TCPReassemblyOptions) normalized() (TCPReassemblyOptions, error) {
	return o.Normalized()
}

// WithReplayClock returns a copy configured for offline replay. disableIdle
// controls whether the default idle timeout is disabled when not explicit.
func (o TCPReassemblyOptions) WithReplayClock(disableIdle bool) TCPReassemblyOptions {
	o.captureReplay = true
	o.disableIdleExpiry = disableIdle
	return o
}
