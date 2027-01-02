package suricata

import (
	"time"

	"github.com/yaklang/shark/pcaputil"
	"github.com/yaklang/shark/suricata/rule"
	"github.com/yaklang/shark/suricata/state"
)

// Config controls rule compilation and runtime engine defaults. Compile-time
// fields and low-level stateful engine fields coexist; higher-level NewEngine
// inherits the runtime fields from the compiled ruleset.
type Config struct {
	HomeNet                string
	ExternalNet            string
	AddressVars            map[string]string
	PortVars               map[string]string
	Strict                 bool
	MaxStreamBytes         int
	MaxPendingFlows        int
	UDPIdleTimeout         time.Duration
	PreserveProtocolParser bool

	// Low-level StatefulEngine fields.
	Epoch               uint64
	MaxTotalStreamBytes int64
	MaxFlows            int
	UDPFlowTimeout      time.Duration
	State               state.Config
	OnAlert             func(Alert)
	OnDiagnostic        func(Diagnostic)
	DisablePrefilter    bool
	RetainFullRuleAST   bool
}

// CompileConfig is an alias for Config for callers that name compile-time
// configuration explicitly.
type CompileConfig = Config

// RuleMeta is a read-only summary of one compiled rule.
type RuleMeta struct {
	SID        int
	GID        int
	Rev        int
	Action     string
	Protocol   string
	Direction  string
	SourceAddr string
	SourcePort string
	DestAddr   string
	DestPort   string
	Message    string
	ClassType  string
	Priority   int
	Metadata   []string
	References map[string]string
	Raw        string
	RuleLine   int
}

// ValidationIssue describes one parse, validation or compilation problem.
type ValidationIssue struct {
	Severity string
	Stage    string
	Line     int
	SID      int
	GID      int
	Keyword  string
	Message  string
	Raw      string
}

// Alert is an independently owned alert emitted by the engine. It carries both
// the matched rule pointer/flow snapshot used by StatefulEngine and flattened
// summary fields used by high-level callers. It never aliases pooled capture
// buffers or internal protocol event storage.
type Alert struct {
	Timestamp time.Time
	// Low-level stateful view.
	Rule *rule.Rule
	Flow FlowSnapshot
	InspectionView
	View       InspectionView
	Profile    string
	Tagged     bool
	EventID    uint64
	References []pcaputil.PacketReference
	// Flattened public summary fields.
	SID           int
	GID           int
	Rev           int
	Action        string
	Message       string
	ClassType     string
	Protocol      string
	AppProto      string
	Direction     int
	SrcIP         string
	SrcPort       int
	DstIP         string
	DstPort       int
	FlowID        uint64
	TCPFlowID     uint64
	TransactionID uint64
	ResponseTo    uint64
	Target        string
	Summary       string
	PacketRefs    []pcaputil.PacketReference
}

// Diagnostic is a runtime engine diagnostic delivered outside matching locks.
type Diagnostic struct {
	Timestamp time.Time
	Flow      FlowSnapshot
	Kind      string
	Message   string
	Rule      *rule.Rule
	SID       int
	GID       int
	Protocol  string
	RuleRaw   string
	FlowID    uint64
	TCPFlowID uint64
}

// EngineStats summarizes engine and capture counters.
type EngineStats struct {
	Events       uint64
	PacketEvents uint64
	StreamEvents uint64
	Transactions uint64
	Alerts       uint64
	Suppressed   uint64
	Diagnostics  uint64
	ActiveFlows  int
	ActiveRules  int

	Reloads                uint64
	PrefilterEnabled       bool
	CandidatesEvaluated    uint64
	RulesSkipped           uint64
	StreamFastFailHTTP     uint64
	StreamFastFailTLS      uint64
	DecompressedHTTPBodies uint64

	PhysicalPackets   uint64
	NormalizedPackets uint64
	FlowPackets       uint64
	StreamFrames      uint64
	FlowsCreated      uint64
	FlowsClosed       uint64
	JoinHits          uint64
	JoinMisses        uint64
	JoinEvictions     uint64

	// Low-level nested views kept for StatefulEngine callers.
	State     state.Stats
	Capture   AdapterStats
	Prefilter PrefilterStats
}

// Stats is the historical name for EngineStats.
type Stats = EngineStats
