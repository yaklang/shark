package suricata

import (
	"time"

	"github.com/yaklang/shark/pcaputil"
)

// Config controls both rule compilation and runtime engine defaults.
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

// Alert is an independently owned alert emitted by the top-level engine. It
// never aliases pooled capture buffers or internal protocol event storage.
type Alert struct {
	Timestamp     time.Time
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
	View          string
	Target        string
	Summary       string
	PacketRefs    []pcaputil.PacketReference
}

// Diagnostic is a runtime engine diagnostic delivered outside matching locks.
type Diagnostic struct {
	Timestamp time.Time
	Kind      string
	Message   string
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
}
