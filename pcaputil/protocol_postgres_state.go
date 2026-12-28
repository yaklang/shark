package pcaputil

import (
	"fmt"
	"time"

	"github.com/yaklang/shark/bin-parser/parser/stream_parser"
)

// postgresColumns is a row description. It is never modified after creation,
// so its size is measured once.
type postgresColumns struct {
	list []map[string]any
	size int64
}
type postgresObject struct {
	statement string
	columns   postgresColumns
	formats   []uint64
}

// postgresObjects holds named statements or portals with their total size.
// storage runs several times per message and a connection can keep hundreds of
// prepared statements, so the total is kept up to date instead of recounted.
type postgresObjects struct {
	byName map[string]postgresObject
	size   int64
}

func (o postgresObject) storage(name string) int64 {
	return int64(96+len(name)+len(o.statement)+8*len(o.formats)) + o.columns.size
}
func (p *postgresObjects) set(name string, o postgresObject) {
	p.remove(name)
	if p.byName == nil {
		p.byName = map[string]postgresObject{}
	}
	p.byName[name] = o
	p.size += o.storage(name)
}
func (p *postgresObjects) remove(name string) {
	if o, ok := p.byName[name]; ok {
		p.size -= o.storage(name)
		delete(p.byName, name)
	}
}

type postgresOperation struct {
	id, cycle                     uint64
	kind, name, statement, target string
	ts                            time.Time
	formats                       []uint64
}
type postgresState struct {
	statements     postgresObjects
	portals        postgresObjects
	queue          []postgresOperation
	cycle          uint64
	clock          time.Time
	recovery, lost bool
	unready        int // while lost: Query and Sync messages without their ReadyForQuery
	copyMode       string
	copyBytes      [2]uint64
	copyDone       [2]bool
	columns        postgresColumns
}

func (s *postgresState) storage() int64 {
	n := int64(512 + len(s.queue)*128)
	for _, q := range s.queue {
		n += int64(len(q.name) + len(q.statement) + 8*len(q.formats))
	}
	return n + s.statements.size + s.portals.size + s.columns.size
}
func (s *postgresState) pop() {
	s.queue[0] = postgresOperation{}
	s.queue = s.queue[1:]
	if len(s.queue) == 0 {
		s.queue = nil
	}
}

// advance moves the session clock. Thirty seconds without a message while a
// reply is outstanding lose the session context. A result that takes longer to
// arrive does not. What was prepared stays unknown until it is observed again.
func (s *postgresState) advance(ts time.Time) {
	silence := ts.Sub(s.clock)
	if silence > 0 {
		s.clock = ts
	}
	if len(s.queue) == 0 || silence <= 30*time.Second {
		return
	}
	unready := 0
	for _, q := range s.queue {
		if q.kind == "Query" || q.kind == "Sync" {
			unready++
		}
	}
	*s = postgresState{clock: s.clock, lost: true, unready: unready}
}

// resync follows a lost session. Every Query and Sync gets one ReadyForQuery,
// so once all have theirs, the next request starts with a known context.
func (s *postgresState) resync(frontend bool, name string) {
	switch {
	case frontend && (name == "Query" || name == "Sync"):
		s.unready++
	case !frontend && name == "ReadyForQuery":
		s.unready--
		s.lost = s.unready > 0
	}
}

// rowLayout returns the columns observed for the result rows of q and, if q
// executes a known portal, that portal.
func (s *postgresState) rowLayout(q postgresOperation) (cols []map[string]any, portal postgresObject, bound bool) {
	cols = s.columns.list
	if q.kind != "Execute" {
		return cols, portal, false
	}
	if portal, bound = s.portals.byName[q.name]; bound {
		cols = portal.columns.list
		if len(cols) == 0 {
			cols = s.statements.byName[portal.statement].columns.list
		}
	}
	return cols, portal, bound
}

// checkPostgresRow compares the value count of a row with its observed layout.
func checkPostgresRow(values int, cols []map[string]any, portal postgresObject) error {
	if len(cols) == 0 {
		return nil
	}
	if len(cols) != values {
		return fmt.Errorf("postgresql: row/column count mismatch")
	}
	if len(portal.formats) > 1 && len(portal.formats) != len(cols) {
		return fmt.Errorf("postgresql: result format count mismatch")
	}
	return nil
}
func (f *binFlow) consumePostgres(dir int, e *ProtocolEvent, result map[string]any) (map[string]any, error) {
	p := f.pg
	s := &p.state
	info, err := p.consume(dir, e.Raw, e.Entry)
	if err != nil {
		return info, err
	}
	meta, _ := result["metadata"].(map[string]any)
	for k, v := range meta {
		info[k] = v
	}
	if e.ID == 0 {
		e.ID = f.a.ids.Add(1)
	}
	s.advance(e.Timestamp)
	frontend := dir == p.frontend
	name, _ := info["Message Name"].(string)
	text := func(k string) string { v, _ := meta[k].(string); return v }
	if s.lost {
		s.resync(frontend, name)
		info["Context Level"] = "expired-context"
		info["Session State Validated"] = false
		return info, nil
	}
	limit := f.a.budget.MaxCollectionElements
	if frontend {
		switch name {
		case "Query", "Parse", "Bind", "Describe", "Execute", "Close", "Sync":
			if s.recovery && name != "Sync" {
				info["Ignored Until Sync"] = true
				break
			}
			if len(s.queue) >= limit {
				return nil, protocolError(ErrResourceExceeded, "PostgreSQL pending operations")
			}
			if s.cycle == 0 {
				s.cycle = e.ID
			}
			q := postgresOperation{id: e.ID, cycle: s.cycle, kind: name, name: text("Portal"), statement: text("Statement"), target: text("Target Type"), ts: e.Timestamp}
			if name == "Parse" {
				q.name = q.statement
			}
			if name == "Describe" || name == "Close" {
				q.name = text("Target")
			}
			if name == "Bind" {
				q.formats, _ = meta["Result Formats"].([]uint64)
				q.formats = append([]uint64(nil), q.formats...)
				_, known := s.statements.byName[q.statement]
				for _, pending := range s.queue {
					if pending.kind == "Parse" && pending.name == q.statement {
						known = true
					}
				}
				info["Statement Observed"] = known
			}
			if name == "Execute" {
				if portal, ok := s.portals.byName[q.name]; ok {
					q.statement = portal.statement
					info["Statement"] = portal.statement
					info["Portal Observed"] = true
				}
			}
			s.queue = append(s.queue, q)
			e.TransactionID = q.cycle
			info["Cycle ID"] = q.cycle
			if name == "Sync" || name == "Query" {
				s.cycle = 0
			}
		case "CopyData", "CopyDone", "CopyFail":
			if s.copyMode != "in" && s.copyMode != "both" {
				return nil, sessionContext("PostgreSQL frontend COPY without observed COPY IN/BOTH")
			}
		}
	} else {
		switch name {
		case "NotificationResponse", "NoticeResponse", "ParameterStatus":
			info["Asynchronous"] = true
		case "Authentication", "BackendKeyData":
		default:
			if len(s.queue) == 0 {
				info["Unmatched"] = true
				break
			}
			q := s.queue[0]
			if q.kind == "Execute" || q.kind == "Describe" && q.target == "P" {
				if o, ok := s.portals.byName[q.name]; ok {
					q.statement = o.statement
				}
			}
			e.ResponseTo = q.id
			e.TransactionID = q.cycle
			info["Cycle ID"] = q.cycle
			info["Operation"] = q.kind
			info["Statement"] = q.statement
			info["Portal"] = q.name
			valid := false
			complete := false
			switch name {
			case "ParseComplete":
				valid = q.kind == "Parse"
				complete = true
				if valid {
					s.statements.set(q.name, postgresObject{})
				}
			case "BindComplete":
				valid = q.kind == "Bind"
				complete = true
				if valid {
					s.portals.set(q.name, postgresObject{statement: q.statement, formats: q.formats})
				}
			case "CloseComplete":
				valid = q.kind == "Close"
				complete = true
				if valid {
					if q.target == "S" {
						s.statements.remove(q.name)
					} else {
						s.portals.remove(q.name)
					}
				}
			case "ParameterDescription":
				valid = q.kind == "Describe"
			case "RowDescription", "NoData":
				valid = q.kind == "Describe" || q.kind == "Query" || q.kind == "Execute"
				list, _ := meta["Columns"].([]map[string]any)
				cols := postgresColumns{list, int64(sessionSnapshotBytes(list))}
				s.columns = cols
				if q.kind == "Describe" {
					complete = true
					if q.target == "P" {
						o := s.portals.byName[q.name]
						o.columns = cols
						s.portals.set(q.name, o)
					} else {
						o := s.statements.byName[q.name]
						o.columns = cols
						s.statements.set(q.name, o)
					}
				}
			case "DataRow":
				valid = q.kind == "Execute" || q.kind == "Query"
				cols, portal, bound := s.rowLayout(q)
				values, _ := meta["Values"].([]map[string]any)
				if err := checkPostgresRow(len(values), cols, portal); err != nil {
					return nil, err
				}

				if len(cols) > 0 {
					copyCols := make([]map[string]any, len(cols))
					for i, c := range cols {
						copyCols[i] = cloneSession(c)
					}
					if bound {
						for i := range copyCols {
							var format uint64
							if len(portal.formats) == 1 {
								format = portal.formats[0]
							} else if len(portal.formats) > 1 {
								format = portal.formats[i]
							}
							copyCols[i]["Format Code"] = format
						}
					}
					stream_parser.AnnotatePostgreSQLRow(info, copyCols)
				}

			case "PortalSuspended":
				valid = q.kind == "Execute"
				complete = true
				info["Portal Suspended"] = true
			case "CommandComplete", "EmptyQueryResponse":
				valid = q.kind == "Execute" || q.kind == "Query"
				complete = q.kind == "Execute"
				s.copyMode = ""
				s.columns = postgresColumns{}
			case "ReadyForQuery":
				valid = q.kind == "Sync" || q.kind == "Query"
				complete = true
				s.recovery = false
				s.copyMode = ""
				s.columns = postgresColumns{}
				if info["Transaction Status"] == "I" {
					s.portals = postgresObjects{}
				}
			case "CopyInResponse", "CopyOutResponse", "CopyBothResponse":
				valid = q.kind == "Execute" || q.kind == "Query"
				s.copyMode = map[string]string{"CopyInResponse": "in", "CopyOutResponse": "out", "CopyBothResponse": "both"}[name]
				s.copyBytes = [2]uint64{}
				s.copyDone = [2]bool{}
			case "CopyData", "CopyDone":
				valid = s.copyMode == "out" || s.copyMode == "both"
				if !valid {
					return nil, sessionContext("PostgreSQL backend COPY without COPY OUT/BOTH")
				}
			case "ErrorResponse":
				valid = true
				info["Operation Failed"] = true
				s.copyMode = ""
				s.columns = postgresColumns{}
				if q.kind != "Query" {
					s.recovery = true
					for len(s.queue) > 0 && s.queue[0].kind != "Sync" {
						s.pop()
					}
				}
			}
			info["Session State Validated"] = valid
			if !valid {
				info["Context Level"] = "partial-or-unexpected-phase"
			}
			if complete && valid {
				s.pop()
			}
		}
	}
	if name == "CopyData" || name == "CopyDone" || name == "CopyFail" {
		if s.copyMode == "" {
			return nil, sessionContext("PostgreSQL COPY payload without COPY state")
		}
		if s.copyDone[dir] {
			return nil, fmt.Errorf("postgresql: COPY message after CopyDone")
		}
		if name == "CopyData" {
			s.copyBytes[dir] += uint64(len(e.Raw) - 5)
		} else {
			s.copyDone[dir] = true
		}
		if len(s.queue) > 0 {
			e.TransactionID = s.queue[0].cycle
			e.ResponseTo = s.queue[0].id
		}
	}
	if s.copyMode != "" {
		info["Copy Mode"] = s.copyMode
		info["Copy Bytes"] = s.copyBytes
		info["Copy Done"] = s.copyDone
	}
	if len(s.statements.byName)+len(s.portals.byName) > limit {
		return nil, protocolError(ErrResourceExceeded, "PostgreSQL statement/portal limit")
	}
	info["Outstanding"] = len(s.queue)
	if err = f.reserveSession(s.storage()); err != nil {
		return nil, err
	}
	return info, nil
}
