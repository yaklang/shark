package pcaputil

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/yaklang/shark/reassembly"
)

// Public type aliases preserve the historical pcaputil reassembly API.
type (
	TrafficPool            = reassembly.TrafficPool
	TrafficFlow            = reassembly.TrafficFlow
	TrafficConnection      = reassembly.TrafficConnection
	TrafficFrame           = reassembly.TrafficFrame
	TrafficFlowCloseReason = reassembly.TrafficFlowCloseReason
	TCPSequenceObservation = reassembly.TCPSequenceObservation
	TCPReassemblyOptions   = reassembly.TCPReassemblyOptions
	TCPReassemblyStats     = reassembly.TCPReassemblyStats
	TCPDeviceCaptureStats  = reassembly.TCPDeviceCaptureStats
	PoolHooks              = reassembly.PoolHooks
	StreamSession          = reassembly.StreamSession
	TCPStreamBuffer        = reassembly.TCPStreamBuffer
	StreamBuffer           = reassembly.TCPStreamBuffer
	FlowKey                = reassembly.FlowKey
)

const (
	TrafficFlowCloseReason_FIN            = reassembly.TrafficFlowCloseReason_FIN
	TrafficFlowCloseReason_RST            = reassembly.TrafficFlowCloseReason_RST
	TrafficFlowCloseReason_CTX_CANCEL     = reassembly.TrafficFlowCloseReason_CTX_CANCEL
	TrafficFlowCloseReason_INACTIVE       = reassembly.TrafficFlowCloseReason_INACTIVE
	TrafficFlowCloseReason_RESOURCE_LIMIT = reassembly.TrafficFlowCloseReason_RESOURCE_LIMIT
)

// NewTrafficPool creates a standalone reassembly pool with default options.
func NewTrafficPool(ctx context.Context) *TrafficPool {
	return reassembly.NewTrafficPool(ctx)
}

func newTrafficPool(ctx context.Context, options TCPReassemblyOptions) *TrafficPool {
	return reassembly.NewTrafficPoolWithOptions(ctx, options, PoolHooks{})
}

// WithTCPReassemblyWorkers opts into concurrent callbacks across flows. Data
// accepted before EOF/cancellation is drained before Start returns. A full
// bounded queue blocks capture; kernel drops still require device statistics.
func WithTCPReassemblyWorkers(workers int) CaptureOption {
	return func(c *CaptureConfig) error {
		if workers < 1 || workers > 64 {
			return fmt.Errorf("TCP workers must be between 1 and 64")
		}
		c.reassemblyOptions.Workers = workers
		return nil
	}
}

// WithTCPReassemblyOptions configures resource limits and optional streaming.
func WithTCPReassemblyOptions(options TCPReassemblyOptions) CaptureOption {
	return func(c *CaptureConfig) error {
		c.reassemblyIdleExplicit = options.IdleTimeout > 0
		normalized, err := options.Normalized()
		c.reassemblyOptions = normalized
		return err
	}
}

// WithCaptureReplayClock marks manually fed PacketAnalyzer input as offline.
func WithCaptureReplayClock() CaptureOption {
	return func(c *CaptureConfig) error {
		c.offlineReplayClock = true
		if c.flowRecords != nil {
			c.flowRecords.SetReplay(true)
		}
		return nil
	}
}

// WithTCPReassemblyStream enables bounded data callbacks for very large flows.
func WithTCPReassemblyStream(chunkBytes int) CaptureOption {
	return func(c *CaptureConfig) error {
		if chunkBytes <= 0 {
			return fmt.Errorf("TCP stream chunk size must be positive")
		}
		c.reassemblyOptions.Stream = true
		c.reassemblyOptions.MaxFrameBytes = chunkBytes
		return nil
	}
}

// WithTCPReassemblyStats reports final capture and reassembly counters.
// Deprecated: use WithOnTCPReassemblyStats.
func WithTCPReassemblyStats(h func(TCPReassemblyStats)) CaptureOption {
	return func(c *CaptureConfig) error { c.onReassemblyStats = h; return nil }
}

// WithOnTCPReassemblyStats reports final capture and reassembly counters.
func WithOnTCPReassemblyStats(callback func(stats TCPReassemblyStats)) CaptureOption {
	return WithTCPReassemblyStats(callback)
}

func (c *CaptureConfig) tcpPoolOptions() TCPReassemblyOptions {
	o, _ := c.reassemblyOptions.Normalized()
	if c.offlineReplayClock || c.Filename != "" {
		o = o.WithReplayClock(!c.reassemblyIdleExplicit)
	}
	return o
}

var _ = time.Second

func newTCPStreamBuffer() *StreamBuffer { return reassembly.NewTCPStreamBuffer() }

// NewFlowKey canonicalizes endpoints into a FlowKey.
func NewFlowKey(srcIP, dstIP net.IP, srcPort, dstPort uint16, ipv6 bool) (FlowKey, bool) {
	return reassembly.NewFlowKey(srcIP, dstIP, srcPort, dstPort, ipv6)
}

// NewConnectionWithSequenceState constructs a detached sequence cursor state.
func NewConnectionWithSequenceState(initialized, synSeen bool, isn, nextSeq uint32) *TrafficConnection {
	return reassembly.NewConnectionWithSequenceState(initialized, synSeen, isn, nextSeq)
}
