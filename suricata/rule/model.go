package rule

import (
	"github.com/yaklang/shark/suricata/data/modifier"
	"github.com/yaklang/shark/suricata/data/numrange"
	"github.com/yaklang/shark/suricata/pcre"
)

// Rule is a suricata rule
type Rule struct {
	Raw                string       `json:"raw"`
	Message            string       `json:"message"`
	MessageChinese     string       `json:"message_chinese"`
	Action             string       `json:"action"`
	Protocol           string       `json:"protocol"`
	Direction          string       `json:"direction"`
	SourceAddress      *AddressRule `json:"source_address"`
	DestinationAddress *AddressRule `json:"destination_address"`
	SourcePort         *PortRule    `json:"source_port"`
	DestinationPort    *PortRule    `json:"destination_port"`

	SettingMap map[string]string
	Sid        int
	Rev        int
	Gid        int
	ClassType  string
	Reference  map[string]string
	Priority   int
	Metadata   []string
	Target     string // src_ip/dest_ip

	ContentRuleConfig *ContentRuleConfig

	RuleUpdatedAt      string `json:"update_at"`
	RuleCreatedAt      string `json:"created_at"`
	Deployment         string `json:"deployment"`
	SignatureSeverity  string `json:"signature_severity"`
	AttackTarget       string `json:"attack_target"`
	FormerCategory     string `json:"former_category"`
	AffectedProduct    string `json:"affected_product"`
	Tag                string `json:"tag"`
	PerformanceImpact  string `json:"performance_impact"`
	MalwareFamily      string `json:"malware_family"`
	MitreTechniqueID   string `json:"mitre_technique_id"`
	MitreTacticID      string `json:"mitre_tactic_id"`
	MitreTechniqueName string `json:"mitre_technique_name"`
	MitreTacticName    string `json:"mitre_tactic_name"`
	Confidence         string `json:"confidence"`
	ReviewedAt         string `json:"reviewed_at"`
	CVE                string `json:"cve"`

	// StateOptions preserves stateful options in source order. Legacy fields in
	// ContentRuleConfig and ContentRule remain populated for compatibility.
	StateOptions []StateOption `json:"state_options,omitempty"`
}

type TagRule struct {
	Kind  string `json:"kind"`
	Count int    `json:"count"`
	Unit  string `json:"unit"`
}

// AppLayerEvent is one app-layer-event predicate. Suricata evaluates the event
// flag produced by the application parser for the current transaction.
type AppLayerEvent struct {
	Name    string `json:"name"`
	Negated bool   `json:"negated,omitempty"`
}

// ASN1Rule models the Suricata asn1 keyword. Checks are combined with OR
// semantics: matching any enabled malformed-encoding condition satisfies the
// keyword.
type ASN1Rule struct {
	Raw               string `json:"raw"`
	OversizeLength    *uint32
	AbsoluteOffset    *uint16
	RelativeOffset    *int
	BitstringOverflow bool
	DoubleOverflow    bool
}

type ContentRuleConfig struct {
	Flow *FlowRule
	Tag  *TagRule

	Thresholding *ThresholdingConfig
	StreamSize   *StateMetricRule
	FlowAge      *StateMetricRule
	FlowPkts     *StateMetricRule
	FlowBytes    *StateMetricRule

	/* DNS Config*/
	DNS *DNSRule

	/* HTTP Config */
	HTTPConfig *HTTPConfig

	/* IP */
	IPConfig *IPLayerRule

	/* TCP */
	TcpConfig *TCPLayerRule

	/* UDP */
	/* Just No Config */

	/* ICMP */
	IcmpConfig *ICMPLayerRule

	/* TLS */
	TLSConfig *TLSRule

	/* HTTP/2, SNMP, DCE/RPC, File */
	HTTP2Config  *HTTP2Rule
	SNMPConfig   *SNMPRule
	DCERPCConfig *DCERPCRule
	FileSize     *numrange.NumRange
	FileSizeDir  uint8

	/* Application-layer protocol/event predicates */
	AppLayerProtocol        string
	AppLayerProtocolNegated bool
	AppLayerProtocols       []AppLayerProtocolCheck
	AppLayerEvents          []AppLayerEvent
	FTPBounce               bool
	ASN1                    *ASN1Rule

	/* Payload Match */
	ContentRules []*ContentRule

	// PrefilterRule is a contentRuleConfig with no more than single config.
	// not implement yet
	PrefilterRule *ContentRuleConfig
}

type FlowRule struct {
	ToClient       bool
	Established    bool
	ToServer       bool
	NotEstablished bool
	Stateless      bool
	OnlyStream     bool
	NoStream       bool
	Tokens         []string
}

type StateOption struct {
	Keyword   string              `json:"keyword"`
	Raw       string              `json:"raw,omitempty"`
	Flow      *FlowRule           `json:"flow,omitempty"`
	FlowBits  *FlowBitsOption     `json:"flowbits,omitempty"`
	FlowInt   *StateValueOption   `json:"flowint,omitempty"`
	XBits     *StateValueOption   `json:"xbits,omitempty"`
	Threshold *ThresholdingConfig `json:"threshold,omitempty"`
	Metric    *StateMetricRule    `json:"metric,omitempty"`
	NoAlert   bool                `json:"noalert,omitempty"`
}

type AppLayerProtocolCheck struct {
	Protocol string `json:"protocol"`
	Negated  bool   `json:"negated,omitempty"`
}

type FlowBitsOperation string

const (
	FlowBitsSet      FlowBitsOperation = "set"
	FlowBitsUnset    FlowBitsOperation = "unset"
	FlowBitsToggle   FlowBitsOperation = "toggle"
	FlowBitsIsSet    FlowBitsOperation = "isset"
	FlowBitsIsNotSet FlowBitsOperation = "isnotset"
	FlowBitsNoAlert  FlowBitsOperation = "noalert"
)

type FlowBitsOption struct {
	Raw       string            `json:"raw"`
	Operation FlowBitsOperation `json:"operation"`
	Name      string            `json:"name,omitempty"`
}

// StateValueOption preserves the complete option while exposing the fields
// shared by flowint and xbits.
type StateValueOption struct {
	Raw       string   `json:"raw"`
	Operation string   `json:"operation,omitempty"`
	Name      string   `json:"name,omitempty"`
	Track     string   `json:"track,omitempty"`
	Expire    *int     `json:"expire,omitempty"`
	Arguments []string `json:"arguments,omitempty"`
}

// StateMetricRule models stream_size and flow.age/flow.pkts/flow.bytes. Some
// keywords do not use Direction, in which case it remains empty.
type StateMetricRule struct {
	Raw       string             `json:"raw"`
	Direction string             `json:"direction,omitempty"`
	Range     *numrange.NumRange `json:"range"`
}

const (
	SubDirAny      uint8 = 0
	SubDirToServer uint8 = 1
	SubDirToClient uint8 = 2
)

type ByteOp struct {
	Kind string `json:"kind"`
	Raw  string `json:"raw"`
}

type ContentRule struct {
	Negative bool
	Content  []byte

	// payload config
	Nocase      bool // case insensitive
	Depth       *int
	Offset      *int
	StartsWith  bool
	EndsWith    bool
	Distance    *int
	Within      *int
	DepthVar    string
	OffsetVar   string
	DistanceVar string
	WithinVar   string
	// DotPrefix applies the Suricata dotprefix transform to the selected
	// sticky buffer before this content match.
	DotPrefix bool
	// Transforms preserves ordered Suricata buffer transforms (such as
	// dotprefix, to_lowercase, header_lowercase, url_decode, strip_whitespace,
	// strip_pseudo_headers, to_sha1, to_sha256, to_md5) applied before matching.
	Transforms []string
	// no effect
	RawBytes bool
	IsDataAt string
	BSize    string
	DSize    string
	// ByteTests preserves every byte_test in source order. ByteTest keeps the
	// last value for compatibility with older callers.
	ByteTests []string
	ByteTest  string
	// won't support
	ByteMath string
	// ByteJumps preserves every byte_jump in source order.
	ByteJumps []string
	ByteJump  string
	// ByteOps preserves byte_test/byte_jump order when they are interleaved.
	ByteOps []ByteOp
	// won't support
	ByteExtract string
	// won't support
	RPC string // sunrpc call
	// won't support
	Replace     []byte
	PCRE        string
	PCREParsed  *pcre.PCRE
	FastPattern bool

	// e.g set,bihinder3
	FlowBits     string
	FlowInt      string
	XBits        string
	NoAlert      bool
	Base64Decode string
	Base64Data   bool

	ExtraFlags []string

	Modifier modifier.Modifier
	// SubDirection records an explicit directional disambiguator on a sticky
	// buffer (e.g. "http.connection: to_client;" or "file.data: to_server;").
	SubDirection uint8
	// BufferInstance identifies the sticky buffer selection that owns this
	// condition. Explicitly selecting a multi-buffer again starts a new group.
	BufferInstance uint32
}
