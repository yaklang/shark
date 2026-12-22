package pcaputil

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"unicode/utf8"
)

type binPostgres struct {
	frontend int // -1 until Startup/SSL/Cancel or unambiguous backend is seen
	tx       byte
	pid      uint32
	pending  int
	ssl      bool
	auth     uint32 // method code of the last backend Authentication request
	state    postgresState
}

func probePostgres(w []byte, limit int) ProbeResult {
	if len(w) == 0 {
		return ProbeResult{Verdict: ProbeReject}
	}
	if postgresTyped(w[0]) {
		return probePostgresTyped(w)
	}
	if len(w) < 8 {
		if w[0] == 0 {
			return probeNeed("postgresql", "3.0", len(w), 8)
		}
		return ProbeResult{Verdict: ProbeReject}
	}
	n := int(binary.BigEndian.Uint32(w[:4]))
	if n < 8 || n > 1<<20 {
		return ProbeResult{Verdict: ProbeReject}
	}
	code := binary.BigEndian.Uint32(w[4:8])
	if code == 80877103 || code == 80877102 || code == 196608 {
		return probeAccept("postgresql", "3.0", 95)
	}
	_ = limit
	return ProbeResult{Verdict: ProbeReject}
}

func probePostgresTyped(w []byte) ProbeResult {
	typ := w[0]
	if len(w) < 5 {
		switch typ {
		case 'd', 'F', 'V', 'v':
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeNeed("postgresql", "3.0", len(w), 5)
	}
	n := uint64(binary.BigEndian.Uint32(w[1:5]))
	if n < 4 || n > 1<<20 {
		return ProbeResult{Verdict: ProbeReject}
	}
	bodyLen := int(n) - 4
	end := min(len(w), 5+bodyLen)
	payload := w[5:end]
	complete := len(payload) == bodyLen

	switch typ {
	case 'X', 'c', '1', '2', '3', 'n', 'I', 's':
		if n != 4 {
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeAccept("postgresql", "3.0", 70)
	case 'Z':
		if n != 5 {
			return ProbeResult{Verdict: ProbeReject}
		}
		if len(payload) < 1 {
			return probeNeed("postgresql", "3.0", len(w), 6)
		}
		if payload[0] != 'I' && payload[0] != 'T' && payload[0] != 'E' {
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeAccept("postgresql", "3.0", 75)
	case 'K':
		if n != 12 {
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeAccept("postgresql", "3.0", 70)
	case 'R':
		if n < 8 {
			return ProbeResult{Verdict: ProbeReject}
		}
		if len(payload) < 4 {
			return probeNeed("postgresql", "3.0", len(w), 9)
		}
		switch binary.BigEndian.Uint32(payload[:4]) {
		case 0, 2, 3, 7, 9:
			if n != 8 {
				return ProbeResult{Verdict: ProbeReject}
			}
		case 5:
			if n != 12 {
				return ProbeResult{Verdict: ProbeReject}
			}
		case 8, 10, 11, 12:
			if n <= 8 {
				return ProbeResult{Verdict: ProbeReject}
			}
		default:
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeAccept("postgresql", "3.0", 80)
	case 'G', 'W', 'H':
		if typ == 'H' && n == 4 {
			return probeAccept("postgresql", "3.0", 70)
		}
		if n < 7 || (n-7)%2 != 0 {
			return ProbeResult{Verdict: ProbeReject}
		}
		if len(payload) < 3 {
			return probeNeed("postgresql", "3.0", len(w), 8)
		}
		if payload[0] > 1 || 7+2*uint64(binary.BigEndian.Uint16(payload[1:3])) != n {
			return ProbeResult{Verdict: ProbeReject}
		}
		for i := 3; i+1 < len(payload); i += 2 {
			code := binary.BigEndian.Uint16(payload[i : i+2])
			if code > 1 || (payload[0] == 0 && code != 0) {
				return ProbeResult{Verdict: ProbeReject}
			}
		}
		return probeAccept("postgresql", "3.0", 75)
	case 'S':
		if n == 4 {
			return probeAccept("postgresql", "3.0", 70)
		}
		if n < 7 {
			return ProbeResult{Verdict: ProbeReject}
		}
		if len(payload) < 2 {
			return probeNeed("postgresql", "3.0", len(w), 7)
		}
		if !postgresParamStatusPrefix(payload, complete) {
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeAccept("postgresql", "3.0", 75)
	case 'A':
		if n < 10 {
			return ProbeResult{Verdict: ProbeReject}
		}
		if len(payload) < 5 {
			return probeNeed("postgresql", "3.0", len(w), 10)
		}
		if int32(binary.BigEndian.Uint32(payload[:4])) <= 0 {
			return ProbeResult{Verdict: ProbeReject}
		}
		if !postgresNotificationPrefix(payload[4:], complete) {
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeAccept("postgresql", "3.0", 75)
	case 'Q', 'f':
		if n < 5 {
			return ProbeResult{Verdict: ProbeReject}
		}
		if len(payload) < 1 {
			return probeNeed("postgresql", "3.0", len(w), 6)
		}
		if !postgresValidUTF8Prefix(payload, complete) || (complete && payload[len(payload)-1] != 0) {
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeAccept("postgresql", "3.0", 70)
	case 'P':
		if n < 8 {
			return ProbeResult{Verdict: ProbeReject}
		}
		if len(payload) < 3 {
			return probeNeed("postgresql", "3.0", len(w), 8)
		}
		if !postgresParsePrefix(payload, bodyLen, complete) {
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeAccept("postgresql", "3.0", 75)
	case 'B':
		if n < 12 {
			return ProbeResult{Verdict: ProbeReject}
		}
		if len(payload) < 4 {
			return probeNeed("postgresql", "3.0", len(w), 9)
		}
		if !postgresBindPrefix(payload, complete) {
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeAccept("postgresql", "3.0", 75)
	case 'C':
		if n < 5 {
			return ProbeResult{Verdict: ProbeReject}
		}
		if len(payload) < 1 {
			return probeNeed("postgresql", "3.0", len(w), 6)
		}
		if !postgresCloseOrCompletePrefix(payload, bodyLen, complete) {
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeAccept("postgresql", "3.0", 70)
	case 'D':
		if n < 6 {
			return ProbeResult{Verdict: ProbeReject}
		}
		if len(payload) < 2 {
			return probeNeed("postgresql", "3.0", len(w), 7)
		}
		if !postgresDescribeOrDataRowPrefix(payload, bodyLen, complete) {
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeAccept("postgresql", "3.0", 70)
	case 'E':
		if n < 7 {
			return ProbeResult{Verdict: ProbeReject}
		}
		if len(payload) < 2 {
			return probeNeed("postgresql", "3.0", len(w), 7)
		}
		if !postgresErrorFieldsPrefix(payload, complete) && !postgresExecutePrefix(payload, bodyLen, complete) {
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeAccept("postgresql", "3.0", 70)
	case 'N':
		if n < 7 {
			return ProbeResult{Verdict: ProbeReject}
		}
		if len(payload) < 2 {
			return probeNeed("postgresql", "3.0", len(w), 7)
		}
		if !postgresErrorFieldsPrefix(payload, complete) {
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeAccept("postgresql", "3.0", 75)
	case 'T':
		if n < 6 {
			return ProbeResult{Verdict: ProbeReject}
		}
		if len(payload) < 2 {
			return probeNeed("postgresql", "3.0", len(w), 7)
		}
		cols := uint64(binary.BigEndian.Uint16(payload[:2]))
		if cols == 0 {
			if n != 6 {
				return ProbeResult{Verdict: ProbeReject}
			}
			return probeAccept("postgresql", "3.0", 70)
		}
		if cols > 4096 || n < 6+19*cols {
			return ProbeResult{Verdict: ProbeReject}
		}
		if len(payload) > 2 && !postgresCStringHeadValid(payload[2:], complete) {
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeAccept("postgresql", "3.0", 75)
	case 't':
		if n < 6 || (n-6)%4 != 0 {
			return ProbeResult{Verdict: ProbeReject}
		}
		if len(payload) < 2 {
			return probeNeed("postgresql", "3.0", len(w), 7)
		}
		if 6+4*uint64(binary.BigEndian.Uint16(payload[:2])) != n {
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeAccept("postgresql", "3.0", 75)
	case 'p':
		if n < 5 {
			return ProbeResult{Verdict: ProbeReject}
		}
		if len(payload) < 1 {
			return probeNeed("postgresql", "3.0", len(w), 6)
		}
		if !postgresCStringHeadValid(payload, complete) {
			return ProbeResult{Verdict: ProbeReject}
		}
		return probeAccept("postgresql", "3.0", 70)
	default:
		return ProbeResult{Verdict: ProbeReject}
	}
}

// postgresRejectNativeAdmission enforces TCP connection-opening and midstream
// role guards on live/PCAP transport flows while preserving isolated unit
// ProtocolSession probes where transportFlow is nil.
func (f *binFlow) postgresRejectNativeAdmission(dir int, wire []byte) bool {
	tf := f.transportFlow
	if tf == nil {
		return false
	}
	if !f.captureTCP || len(wire) == 0 {
		return true
	}
	// On an observed fresh TCP connection with no reassembly gap, PostgreSQL 3.0
	// always begins on the client side with an untyped Startup/SSL/Cancel packet.
	freshOpening := f.tcpClientKnown &&
		tf.ClientConn != nil && tf.ClientConn.synSeen &&
		!tf.reassemblyIncomplete &&
		f.directions[0].offset == 0 && f.directions[1].offset == 0 &&
		len(f.directions[1-dir].buffer) == 0 && !f.directions[1-dir].stopped &&
		!f.plaintextGap[dir]
	if freshOpening {
		if dir != f.tcpClientDir || postgresTyped(wire[0]) {
			return true
		}
		return false
	}
	// On an off-port midstream TCP flow without observed Startup, ambiguous
	// direction-dependent tags cannot establish frontend/backend roles and would
	// only emit false context-required diagnostics.
	if !f.port(5432) && postgresTyped(wire[0]) && !postgresUnambiguousMidstreamRole(wire[0]) {
		return true
	}
	return false
}

func postgresUnambiguousMidstreamRole(typ byte) bool {
	switch typ {
	case 'R', 'K', 'Z', 'T', '1', '2', '3', 'N', 'A', 'Q', 'P', 'B', 'X', 'H':
		return true
	}
	return false
}

func postgresValidUTF8Prefix(b []byte, complete bool) bool {
	for len(b) > 0 {
		if b[0] < 0x80 {
			b = b[1:]
			continue
		}
		if !complete && !utf8.FullRune(b) {
			if b[0] < 0xc2 || b[0] > 0xf4 {
				return false
			}
			for i := 1; i < len(b); i++ {
				if b[i] < 0x80 || b[i] > 0xbf {
					return false
				}
			}
			return true
		}
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 {
			return false
		}
		b = b[size:]
	}
	return true
}

func postgresNoControlUTF8(b []byte, allowWhitespace, complete bool) bool {
	if !postgresValidUTF8Prefix(b, complete) {
		return false
	}
	for _, c := range b {
		if c == 0x7f {
			return false
		}
		if c < 0x20 {
			if allowWhitespace && (c == '\t' || c == '\n' || c == '\r') {
				continue
			}
			return false
		}
	}
	return true
}

func postgresSingleCString(b []byte, allowWhitespace, complete bool) bool {
	idx := bytes.IndexByte(b, 0)
	if idx < 0 {
		return !complete && postgresNoControlUTF8(b, allowWhitespace, false)
	}
	return idx == len(b)-1 && postgresNoControlUTF8(b[:idx], allowWhitespace, true)
}

func postgresCStringHeadValid(b []byte, complete bool) bool {
	idx := bytes.IndexByte(b, 0)
	if idx < 0 {
		return !complete && postgresNoControlUTF8(b, false, false)
	}
	return idx > 0 && postgresNoControlUTF8(b[:idx], false, true)
}

func postgresNotificationPrefix(b []byte, complete bool) bool {
	if len(b) == 0 || b[0] == 0 {
		return false
	}
	idx := bytes.IndexByte(b, 0)
	if idx < 0 {
		return !complete && postgresNoControlUTF8(b, false, false)
	}
	if !postgresNoControlUTF8(b[:idx], false, true) {
		return false
	}
	return postgresSingleCString(b[idx+1:], true, complete)
}

func postgresParamStatusPrefix(b []byte, complete bool) bool {
	if len(b) == 0 || b[0] == 0 {
		return false
	}
	idx := bytes.IndexByte(b, 0)
	name := b
	if idx >= 0 {
		name = b[:idx]
	}
	for _, c := range name {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	if idx < 0 {
		return !complete
	}
	return postgresSingleCString(b[idx+1:], true, complete)
}

func postgresParsePrefix(b []byte, bodyLen int, complete bool) bool {
	idx := bytes.IndexByte(b, 0)
	if idx < 0 {
		return !complete && postgresNoControlUTF8(b, false, false)
	}
	if !postgresNoControlUTF8(b[:idx], false, true) {
		return false
	}
	rest := b[idx+1:]
	qIdx := bytes.IndexByte(rest, 0)
	if qIdx < 0 {
		return !complete && postgresNoControlUTF8(rest, true, false)
	}
	if !postgresNoControlUTF8(rest[:qIdx], true, true) {
		return false
	}
	rem := bodyLen - (idx + 1 + qIdx + 1)
	if rem < 2 || (rem-2)%4 != 0 {
		return false
	}
	tail := rest[qIdx+1:]
	if len(tail) >= 2 && 2+4*int(binary.BigEndian.Uint16(tail[:2])) != rem {
		return false
	}
	return true
}

func postgresBindPrefix(b []byte, complete bool) bool {
	idx := bytes.IndexByte(b, 0)
	if idx < 0 {
		return !complete && postgresNoControlUTF8(b, false, false)
	}
	if !postgresNoControlUTF8(b[:idx], false, true) {
		return false
	}
	rest := b[idx+1:]
	sIdx := bytes.IndexByte(rest, 0)
	if sIdx < 0 {
		return !complete && postgresNoControlUTF8(rest, false, false)
	}
	if !postgresNoControlUTF8(rest[:sIdx], false, true) {
		return false
	}
	tail := rest[sIdx+1:]
	if len(tail) >= 2 {
		fmtCount := int(binary.BigEndian.Uint16(tail[:2]))
		if fmtCount > 4096 {
			return false
		}
		limit := min(len(tail), 2+2*fmtCount)
		for at := 2; at+1 < limit; at += 2 {
			if binary.BigEndian.Uint16(tail[at:at+2]) > 1 {
				return false
			}
		}
	}
	return true
}

func postgresCloseOrCompletePrefix(b []byte, bodyLen int, complete bool) bool {
	if bodyLen >= 2 && (b[0] == 'S' || b[0] == 'P') && postgresSingleCString(b[1:], false, complete) {
		return true
	}
	if b[0] < 'A' || b[0] > 'Z' {
		return false
	}
	idx := bytes.IndexByte(b, 0)
	tag := b
	if idx >= 0 {
		if idx != len(b)-1 {
			return false
		}
		tag = b[:idx]
	} else if complete {
		return false
	}
	for _, c := range tag {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func postgresDescribeOrDataRowPrefix(b []byte, bodyLen int, complete bool) bool {
	if (b[0] == 'S' || b[0] == 'P') && postgresSingleCString(b[1:], false, complete) {
		return true
	}
	cols := int(binary.BigEndian.Uint16(b[:2]))
	if cols == 0 {
		return bodyLen == 2
	}
	if cols > 4096 || bodyLen < 2+4*cols {
		return false
	}
	at := 2
	for col := 0; col < cols; col++ {
		if at+4 > len(b) {
			return !complete
		}
		vlen := int(int32(binary.BigEndian.Uint32(b[at : at+4])))
		if vlen < -1 {
			return false
		}
		at += 4
		if vlen > 0 {
			if at+vlen > bodyLen {
				return false
			}
			at += vlen
		}
	}
	if complete && at != bodyLen {
		return false
	}
	return true
}

func postgresErrorFieldsPrefix(b []byte, complete bool) bool {
	if len(b) == 0 || b[0] == 0 {
		return false
	}
	for len(b) > 0 {
		if b[0] == 0 {
			return len(b) == 1
		}
		c := b[0]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
		idx := bytes.IndexByte(b[1:], 0)
		if idx < 0 {
			return !complete && postgresNoControlUTF8(b[1:], true, false)
		}
		if !postgresNoControlUTF8(b[1:1+idx], true, true) {
			return false
		}
		b = b[2+idx:]
	}
	return !complete
}

func postgresExecutePrefix(b []byte, bodyLen int, complete bool) bool {
	if bodyLen < 5 {
		return false
	}
	idx := bytes.IndexByte(b, 0)
	if idx < 0 {
		return !complete && len(b) <= bodyLen-5 && postgresNoControlUTF8(b, false, false)
	}
	if !postgresNoControlUTF8(b[:idx], false, true) || idx+5 != bodyLen {
		return false
	}
	if len(b) >= idx+5 && int32(binary.BigEndian.Uint32(b[idx+1:idx+5])) < 0 {
		return false
	}
	return true
}

func postgresTyped(b byte) bool {
	switch b {
	case 'Q', 'P', 'B', 'D', 'E', 'S', 'C', 'X', 'H', 'p', 'F', 'd', 'c', 'f',
		'R', 'K', 'Z', 'T', '1', '2', '3', 'N', 'A', 'G', 'I', 'V', 'W', 'n', 't', 'v', 's':
		return true
	}
	return false
}

func (f *binFlow) framePostgres(dir int, w []byte) (int, *binSpec, error) {
	p := f.pg
	if p == nil {
		return 0, nil, sessionContext("PostgreSQL session was not observed")
	}
	if err := f.reserveSession(p.state.storage()); err != nil {
		return 0, nil, err
	}
	if p.ssl && p.frontend >= 0 && dir != p.frontend && len(w) >= 1 {
		if w[0] != 'S' && w[0] != 'N' {
			return 0, nil, fmt.Errorf("postgresql: invalid SSL negotiation response")
		}
		return 1, f.spec("postgresql_fields", "PostgreSQLSSLResponseFields"), nil
	}
	if len(w) < 4 {
		return 0, nil, nil
	}
	typed := postgresTyped(w[0])
	var n int
	if typed {
		if len(w) < 5 {
			return 0, nil, nil
		}
		n = 1 + int(binary.BigEndian.Uint32(w[1:5]))
		if n < 5 {
			return 0, nil, fmt.Errorf("postgresql: typed length too small")
		}
	} else {
		n = int(binary.BigEndian.Uint32(w[:4]))
		if n < 8 {
			return 0, nil, fmt.Errorf("postgresql: untyped length too small")
		}
	}
	if n > f.a.config.MaxMessageBytes {
		return f.a.config.MaxMessageBytes + 1, nil, nil
	}
	if n > len(w) {
		return n, nil, nil
	}
	if err := f.reserveSession(p.state.storage() + int64(n)*8); err != nil {
		return 0, nil, err
	}
	entry, err := p.entry(dir, w[:n], typed)
	if err != nil {
		return 0, nil, err
	}
	return n, f.spec("postgresql_fields", entry), nil
}

func (p *binPostgres) entry(dir int, w []byte, typed bool) (string, error) {
	if !typed {
		code := binary.BigEndian.Uint32(w[4:8])
		if p.frontend >= 0 && p.frontend != dir {
			return "", sessionContext("PostgreSQL Startup sent from observed backend")
		}
		p.frontend = dir
		switch code {
		case 80877103:
			p.ssl = true
			return "PostgreSQLSSLRequestFields", nil
		case 80877102:
			return "PostgreSQLCancelFields", nil
		case 196608:
			return "PostgreSQLStartupFields", nil
		default:
			return "", fmt.Errorf("postgresql: unknown untyped protocol %d", code)
		}
	}
	if len(w) == 1 {
		if p.frontend >= 0 && dir != p.frontend {
			return "PostgreSQLSSLResponseFields", nil
		}
		return "", sessionContext("PostgreSQL SSL response without a client SSLRequest")
	}
	typ := w[0]
	frontend := p.frontend == dir
	if p.frontend < 0 {
		switch typ {
		case 'R', 'K', 'Z', 'T', '1', '2', '3', 'N', 'A':
			p.frontend = 1 - dir
			frontend = false
		case 'Q', 'P', 'B', 'X', 'H', 'p':
			p.frontend = dir
			frontend = true
		default:
			return "", sessionContext("PostgreSQL ambiguous typed message before Startup")
		}
	}
	if frontend && typ == 'p' {
		// The p layout depends on the authentication request it answers.
		switch p.auth {
		case 3, 5:
			return "PostgreSQLPasswordFields", nil
		case 10:
			return "PostgreSQLSASLInitialFields", nil
		case 11:
			return "PostgreSQLSASLSCRAMResponseFields", nil
		}
	}
	if frontend {
		return "PostgreSQLFrontendFields", nil
	}
	return "PostgreSQLBackendFields", nil
}

func (p *binPostgres) consume(dir int, raw []byte, entry string) (map[string]any, error) {
	info := map[string]any{
		"Entry":                   entry,
		"Frontend":                p.frontend == dir,
		"Session State Validated": false,
		"Context Level":           "observed",
	}
	if entry == "PostgreSQLSSLResponseFields" && len(raw) == 1 {
		info["Transport Response"] = string(raw)
		info["Message Name"] = "SSLResponse"
		p.ssl = false
		if raw[0] == 'S' {
			info["Encrypted"] = true
		}
		return info, nil
	}
	if len(raw) >= 5 && postgresTyped(raw[0]) {
		info["Type Code"] = string([]byte{raw[0]})
		name := postgresMessageName(raw[0], p.frontend == dir)
		info["Message Name"] = name
		switch name {
		case "Query", "Parse", "Bind", "Describe", "Execute", "Sync":
			p.pending++
			info["Outstanding"] = p.pending
		case "ReadyForQuery":
			if len(raw) >= 6 {
				p.tx = raw[5]
				info["Transaction Status"] = string([]byte{p.tx})
			}
			p.pending = 0
		case "CommandComplete", "ErrorResponse":
			if p.pending > 0 {
				p.pending--
			}
		case "Authentication":
			if len(raw) >= 9 {
				p.auth = binary.BigEndian.Uint32(raw[5:9])
			}
		case "BackendKeyData":
			if len(raw) >= 13 {
				p.pid = binary.BigEndian.Uint32(raw[5:9])
				info["Process ID"] = p.pid
			}
		}
	} else if len(raw) >= 8 {
		info["Message Name"] = entry
	}
	return info, nil
}

func postgresMessageName(typ byte, frontend bool) string {
	if frontend {
		switch typ {
		case 'Q':
			return "Query"
		case 'P':
			return "Parse"
		case 'B':
			return "Bind"
		case 'D':
			return "Describe"
		case 'E':
			return "Execute"
		case 'S':
			return "Sync"
		case 'C':
			return "Close"
		case 'X':
			return "Terminate"
		case 'H':
			return "Flush"
		}
		return string([]byte{typ})
	}
	switch typ {
	case 'R':
		return "Authentication"
	case 'E':
		return "ErrorResponse"
	case 'Z':
		return "ReadyForQuery"
	case 'T':
		return "RowDescription"
	case 'D':
		return "DataRow"
	case 'C':
		return "CommandComplete"
	case 'K':
		return "BackendKeyData"
	case '1':
		return "ParseComplete"
	case '2':
		return "BindComplete"
	case '3':
		return "CloseComplete"
	case 'S':
		return "ParameterStatus"
	case 'N':
		return "NoticeResponse"
	}
	return string([]byte{typ})
}
