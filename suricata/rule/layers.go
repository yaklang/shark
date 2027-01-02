package rule

type ICMPLayerRule struct {
	IType     *NumRange // itype
	ICode     *NumRange // icode
	ICMPId    *int      // icmp_id
	ICMPSeq   *int
	ICMPv6MTU *NumRange
}

type IPLayerRule struct {
	TTL *NumRange
	/*
		IP Option	Description
		rr	Record Route
		eol	End of List
		nop	No Op
		ts	Time Stamp
		sec	IP Security
		esec	IP Extended Security
		lsrr	Loose Source Routing
		ssrr	Strict Source Routing
		satid	Stream Identifier
		any	any IP options are set
	*/
	IPOpts     string
	Sameip     bool
	IPProto    string
	Id         *NumRange
	Geoip      string
	FragBits   string
	FragOffset *NumRange
	Tos        *NumRange
}

type DNSRule struct {
	OpcodeNegative bool
	OpcodeSet      bool
	Opcode         int
	RCode          *NumRange
	RRType         *NumRange
}

type HTTPConfig struct {
	// deprecated and not implemented
	Uricontent string
	Urilen     *NumRange
}

type TCPLayerRule struct {
	Seq            *int
	Ack            *int
	NegativeWindow bool
	Window         *int
	TCPMss         *NumRange
	Flags          string
}

type HTTP2Rule struct {
	FrameType        uint8
	FrameTypeSet     bool
	FrameTypeNegated bool
	Window           *NumRange
}

type SNMPRule struct {
	Version *NumRange
}

type DCERPCRule struct {
	IfaceUUID    string
	IfaceVersion *NumRange
	IfaceAnyFrag bool
	Opnum        []*NumRange
	OpnumNegated bool
}
