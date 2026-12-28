// Package shark parses complete protocol messages, incremental sessions and
// packet captures. No capture device is opened when reading an io.Reader.
package shark

import (
	"context"
	"errors"
	"io"
	"slices"

	binparser "github.com/yaklang/shark/bin-parser"
	"github.com/yaklang/shark/bin-parser/parser"
	"github.com/yaklang/shark/bin-parser/parser/base"
	"github.com/yaklang/shark/pcaputil"
)

type (
	ProtocolInfo   = binparser.ProtocolInfo
	Node           = base.Node
	StructuredPlan = parser.StructuredPlan
	Event          = pcaputil.ProtocolEvent
	View           = pcaputil.ProtocolView
	Stats          = pcaputil.ProtocolStats
	Budget         = pcaputil.ParserBudget
	Session        = pcaputil.ProtocolSession
	SessionOption  = pcaputil.ProtocolSessionOption
	CaptureOption  = pcaputil.CaptureOption
	FlowRecord     = pcaputil.FlowRecord
	File           = pcaputil.File
	FileExtraction = pcaputil.FileExtraction
)

// Protocols returns a copy of the embedded catalog. A row can represent a
// bounded profile or an entry point within a larger protocol.
func Protocols() []ProtocolInfo { return slices.Clone(binparser.ProtocolCatalog) }

// ParseStructured decodes one complete, explicitly framed message.
func ParseStructured(data []byte, rule string, entry ...string) (map[string]any, error) {
	return parser.ParseStructured(data, rule, entry...)
}

// ParseStructuredWithConfig supplies explicit per-message context.
func ParseStructuredWithConfig(data []byte, rule string, config map[string]any, entry ...string) (map[string]any, error) {
	return parser.ParseStructuredWithConfig(data, rule, config, entry...)
}

// PrepareStructured builds a reusable plan for an exact native entry.
func PrepareStructured(rule, entry string) (*StructuredPlan, error) {
	return parser.PrepareStructured(rule, entry)
}

// ParseBinary returns the original parser tree, including field locations.
func ParseBinary(r io.Reader, rule string, entry ...string) (*Node, error) {
	return parser.ParseBinary(r, rule, entry...)
}

// NewSession accepts ordered TCP bytes or individual UDP datagrams. Use one
// session per flow. Direction zero is the first observed endpoint. Call Close
// at EOF to obtain any final messages or diagnostics.
func NewSession(transport string, first, second uint16, budget Budget, options ...SessionOption) (Session, error) {
	opts := []SessionOption{pcaputil.WithSessionTransport(transport), pcaputil.WithSessionPorts(first, second)}
	return pcaputil.NewProtocolSessionWithOptions(budget, append(opts, options...)...)
}

// Analyze consumes pcap or pcapng, borrowing r until it returns. visit is
// serialized across workers and may retain events. A nil visit requests stats
// only. The context and subscriptions here take precedence over options.
// To interrupt a blocked Read the caller must also unblock the underlying reader.
func Analyze(ctx context.Context, r io.Reader, visit func(*Event) error, options ...CaptureOption) (Stats, error) {
	return analyze(ctx, r, visit, pcaputil.WithOnProtocolMessage, options)
}

// Scan serializes callback-scoped message views and defers field projection.
// Never retain a View or its read-only Raw slice. Call Fields selectively.
// Deferred messages stay deferred in the statistics even when inspected.
// Use Analyze when events must survive the callback.
func Scan(ctx context.Context, r io.Reader, visit func(View) error, options ...CaptureOption) (Stats, error) {
	if visit == nil {
		return Stats{}, errors.New("shark: Scan requires a visitor")
	}
	return analyze(ctx, r, visit, pcaputil.WithOnProtocolView, options)
}

func analyze[T any](ctx context.Context, r io.Reader, visit func(T) error, subscribe func(func(T)) CaptureOption, options []CaptureOption) (Stats, error) {
	var stats Stats
	if ctx == nil || r == nil {
		return stats, errors.New("shark: context and reader are required")
	}
	if err := ctx.Err(); err != nil {
		return stats, err
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	var visitErr error
	var callback func(T)
	if visit != nil {
		callback = func(e T) {
			if visitErr != nil || run.Err() != nil {
				return
			}
			if err := visit(e); err != nil {
				visitErr = err
				cancel()
			}
		}
	}
	opts := slices.Clone(options)
	opts = append(opts, pcaputil.WithContext(run), subscribe(callback), pcaputil.WithOnProtocolStats(func(s Stats) { stats = s }))
	err := pcaputil.ReplayPcap(r, opts...)
	return stats, errors.Join(visitErr, ctx.Err(), err)
}

// Rule is a reusable, compiled YAML protocol definition.
type Rule = base.Rule

// CompileRule prepares a trusted custom rule independently of the embedded catalog.
func CompileRule(source []byte) (*Rule, error) { return base.CompileRule(source) }
