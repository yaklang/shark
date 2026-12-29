package suricata

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/yaklang/shark/pcaputil"
	"github.com/yaklang/shark/suricata/engine"
)

type engineOptions struct {
	onAlert          func(*Alert)
	onDiagnostic     func(Diagnostic)
	maxStreamBytes   int
	maxPendingFlows  int
	udpIdleTimeout   time.Duration
	preserveParser   bool
	disablePrefilter bool
}

// EngineOption configures runtime behavior of a top-level Engine.
type EngineOption func(*engineOptions)

func WithOnAlert(callback func(*Alert)) EngineOption {
	return func(o *engineOptions) { o.onAlert = callback }
}

func WithOnDiagnostic(callback func(Diagnostic)) EngineOption {
	return func(o *engineOptions) { o.onDiagnostic = callback }
}

func WithRuntimeConfig(cfg Config) EngineOption {
	return func(o *engineOptions) {
		o.maxStreamBytes = cfg.MaxStreamBytes
		o.maxPendingFlows = cfg.MaxPendingFlows
		o.udpIdleTimeout = cfg.UDPIdleTimeout
		o.preserveParser = cfg.PreserveProtocolParser
	}
}

func WithMaxStreamBytes(bytes int) EngineOption {
	return func(o *engineOptions) { o.maxStreamBytes = bytes }
}

func WithMaxPendingFlows(flows int) EngineOption {
	return func(o *engineOptions) { o.maxPendingFlows = flows }
}

func WithUDPIdleTimeout(timeout time.Duration) EngineOption {
	return func(o *engineOptions) { o.udpIdleTimeout = timeout }
}

func WithPreserveProtocolParser(preserve bool) EngineOption {
	return func(o *engineOptions) { o.preserveParser = preserve }
}

func WithDisablePrefilter(disable bool) EngineOption {
	return func(o *engineOptions) { o.disablePrefilter = disable }
}

// Engine is a concurrency-safe top-level Suricata engine. One Engine can be
// attached to at most one active capture at a time, while its CompiledRuleset
// can be shared by many engines.
type Engine struct {
	lifecycleMu sync.Mutex
	stateful    *engine.StatefulEngine
	current     *CompiledRuleset
	closed      bool
	attached    bool

	callbackMu   sync.Mutex
	onAlert      func(*Alert)
	onDiagnostic func(Diagnostic)
}

var (
	errEngineClosed   = errors.New("suricata engine is closed")
	errEngineAttached = errors.New("suricata engine is already attached to an active capture")
	errNilRuleset     = errors.New("nil compiled ruleset")
)

func viewLabel(view engine.InspectionView) string {
	switch view {
	case engine.ViewPhysicalPacket:
		return "physical"
	case engine.ViewNormalizedPacket:
		return "packet"
	case engine.ViewStream:
		return "stream"
	case engine.ViewTransaction:
		return "transaction"
	case engine.ViewFlowCreated:
		return "flow-created"
	case engine.ViewFlowClosed:
		return "flow-closed"
	default:
		return ""
	}
}

func toAlert(alert engine.Alert) *Alert {
	out := &Alert{
		Timestamp:     alert.Timestamp,
		Direction:     alert.Direction,
		Protocol:      alert.Protocol,
		Target:        alert.Target,
		Summary:       alert.Summary,
		View:          viewLabel(alert.View),
		FlowID:        alert.FlowID,
		TCPFlowID:     alert.TCPFlowID,
		TransactionID: alert.TransactionID,
		ResponseTo:    alert.ResponseTo,
	}
	if alert.Rule != nil {
		out.SID = alert.Rule.Sid
		out.GID = alert.Rule.Gid
		out.Rev = alert.Rule.Rev
		out.Action = alert.Rule.Action
		out.Message = alert.Rule.Message
		out.ClassType = alert.Rule.ClassType
		if out.Protocol == "" {
			out.Protocol = alert.Rule.Protocol
		}
	}
	if out.AppProto == "" {
		if alert.Protocol != "" {
			out.AppProto = alert.Protocol
		} else if alert.Rule != nil {
			out.AppProto = alert.Rule.Protocol
		}
	}
	var src, dst engine.Endpoint
	if alert.Direction == 1 {
		src, dst = alert.Flow.Second, alert.Flow.First
	} else {
		src, dst = alert.Flow.First, alert.Flow.Second
	}
	if src.Address.IsValid() {
		out.SrcIP = src.Address.String()
	}
	if dst.Address.IsValid() {
		out.DstIP = dst.Address.String()
	}
	out.SrcPort = int(src.Port)
	out.DstPort = int(dst.Port)
	if len(alert.References) > 0 {
		out.PacketRefs = append([]pcaputil.PacketReference(nil), alert.References...)
	}
	return out
}

func toDiagnostic(diag engine.Diagnostic) Diagnostic {
	out := Diagnostic{
		Timestamp: diag.Timestamp,
		Kind:      diag.Kind,
		Message:   diag.Message,
	}
	if diag.Rule != nil {
		out.SID = diag.Rule.Sid
		out.GID = diag.Rule.Gid
		out.RuleRaw = diag.Rule.Raw
	}
	return out
}

// NewEngine creates an engine from an optional precompiled ruleset. Runtime
// defaults are inherited from the ruleset's compile Config and can be overridden
// by options. The engine acquires its own reference to initial.
func NewEngine(initial *CompiledRuleset, opts ...EngineOption) (*Engine, error) {
	options := engineOptions{}
	if initial != nil {
		cfg := initial.config
		options.maxStreamBytes = cfg.MaxStreamBytes
		options.maxPendingFlows = cfg.MaxPendingFlows
		options.udpIdleTimeout = cfg.UDPIdleTimeout
		options.preserveParser = cfg.PreserveProtocolParser
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}

	e := &Engine{onAlert: options.onAlert, onDiagnostic: options.onDiagnostic}
	var current *CompiledRuleset
	if initial != nil {
		if !initial.addRef() {
			return nil, fmt.Errorf("compiled ruleset is closed")
		}
		current = initial
	} else {
		snapshot, err := engine.CompileSnapshot(nil, engine.SnapshotConfig{DisablePrefilter: options.disablePrefilter})
		if err != nil {
			return nil, err
		}
		current = newCompiledRuleset(snapshot, nil, Config{
			MaxStreamBytes:         options.maxStreamBytes,
			MaxPendingFlows:        options.maxPendingFlows,
			UDPIdleTimeout:         options.udpIdleTimeout,
			PreserveProtocolParser: options.preserveParser,
		})
	}

	engineCfg := engine.Config{
		MaxStreamBytes:         options.maxStreamBytes,
		MaxFlows:               options.maxPendingFlows,
		UDPFlowTimeout:         options.udpIdleTimeout,
		PreserveProtocolParser: options.preserveParser,
		DisablePrefilter:       options.disablePrefilter,
		OnAlert: func(alert engine.Alert) {
			converted := toAlert(alert)
			e.callbackMu.Lock()
			cb := e.onAlert
			if cb != nil {
				cb(converted)
			}
			e.callbackMu.Unlock()
		},
		OnDiagnostic: func(diag engine.Diagnostic) {
			converted := toDiagnostic(diag)
			e.callbackMu.Lock()
			cb := e.onDiagnostic
			if cb != nil {
				cb(converted)
			}
			e.callbackMu.Unlock()
		},
	}
	stateful, err := engine.NewStatefulEngineFromSnapshot(current.snapshot, engineCfg)
	if err != nil {
		current.release()
		return nil, err
	}
	e.stateful = stateful
	e.current = current
	return e, nil
}

// Reload atomically swaps in next precompiled ruleset without interrupting
// capture processing or dropping active flow state (flowbits, xbits, flowint,
// thresholds and stream buffers are preserved).
func (e *Engine) Reload(next *CompiledRuleset) error {
	if e == nil {
		return errEngineClosed
	}
	if next == nil {
		return errNilRuleset
	}
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()
	if e.closed {
		return errEngineClosed
	}
	if !next.addRef() {
		return fmt.Errorf("compiled ruleset is closed")
	}
	if err := e.stateful.ReloadSnapshot(next.snapshot); err != nil {
		next.release()
		return err
	}
	old := e.current
	e.current = next
	if old != nil {
		old.release()
	}
	return nil
}

// CaptureOption returns a pcaputil option that wires this engine into
// shark.Analyze, shark.Scan, pcaputil.ReplayPcap, pcaputil.Sniff or
// pcaputil.NewPacketAnalyzer in a single pass.
func (e *Engine) CaptureOption() pcaputil.CaptureOption {
	return func(config *pcaputil.CaptureConfig) error {
		if e == nil {
			return errEngineClosed
		}
		e.lifecycleMu.Lock()
		if e.closed {
			e.lifecycleMu.Unlock()
			return errEngineClosed
		}
		if e.attached {
			e.lifecycleMu.Unlock()
			return errEngineAttached
		}
		e.attached = true
		stateful := e.stateful
		e.lifecycleMu.Unlock()

		if stateful == nil {
			e.clearAttached()
			return errEngineClosed
		}
		if err := stateful.CaptureOption()(config); err != nil {
			e.clearAttached()
			return err
		}
		finish := pcaputil.WithCaptureFinishedCallback(func() { e.clearAttached() })
		if err := finish(config); err != nil {
			e.clearAttached()
			return err
		}
		return nil
	}
}

func (e *Engine) clearAttached() {
	e.lifecycleMu.Lock()
	e.attached = false
	e.lifecycleMu.Unlock()
}

// Stats returns current runtime counters for the engine.
func (e *Engine) Stats() EngineStats {
	if e == nil {
		return EngineStats{}
	}
	e.lifecycleMu.Lock()
	stateful := e.stateful
	e.lifecycleMu.Unlock()
	if stateful == nil {
		return EngineStats{}
	}
	stats := stateful.Stats()
	return EngineStats{
		Events:                 stats.Events,
		PacketEvents:           stats.PacketEvents,
		StreamEvents:           stats.StreamEvents,
		Transactions:           stats.Transactions,
		Alerts:                 stats.Alerts,
		Suppressed:             stats.Suppressed,
		Diagnostics:            stats.Diagnostics,
		ActiveFlows:            stats.ActiveFlows,
		ActiveRules:            stats.Prefilter.ActiveRules,
		Reloads:                stats.Prefilter.Reloads,
		PrefilterEnabled:       stats.Prefilter.Enabled,
		CandidatesEvaluated:    stats.Prefilter.CandidatesEvaluated,
		RulesSkipped:           stats.Prefilter.RulesSkipped,
		StreamFastFailHTTP:     stats.Prefilter.StreamFastFailHTTP,
		StreamFastFailTLS:      stats.Prefilter.StreamFastFailTLS,
		DecompressedHTTPBodies: stats.Prefilter.DecompressedHTTPBodies,
		PhysicalPackets:        stats.Capture.PhysicalPackets,
		NormalizedPackets:      stats.Capture.NormalizedPackets,
		FlowPackets:            stats.Capture.FlowPackets,
		StreamFrames:           stats.Capture.StreamFrames,
		FlowsCreated:           stats.Capture.FlowsCreated,
		FlowsClosed:            stats.Capture.FlowsClosed,
		JoinHits:               stats.Capture.JoinHits,
		JoinMisses:             stats.Capture.JoinMisses,
		JoinEvictions:          stats.Capture.JoinEvictions,
	}
}

// Close releases the engine and its reference to the bound ruleset. It is
// idempotent and rejects future Reload/CaptureOption calls.
func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
	e.lifecycleMu.Lock()
	if e.closed {
		e.lifecycleMu.Unlock()
		return nil
	}
	e.closed = true
	e.attached = false
	stateful := e.stateful
	e.stateful = nil
	current := e.current
	e.current = nil
	e.lifecycleMu.Unlock()

	var err error
	if stateful != nil {
		err = stateful.Close()
	}
	if current != nil {
		current.release()
	}
	return err
}
