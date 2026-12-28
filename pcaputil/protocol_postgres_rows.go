package pcaputil

import "github.com/yaklang/shark/bin-parser/parser/stream_parser"

// WithPostgreSQLDataRows controls whether PostgreSQL result rows (DataRow)
// are decoded and delivered, which is the default. When disabled, a row is
// still framed and its structure checked against the observed columns, but its
// values are not decoded and it produces no event. All other messages,
// including COPY data, keep their events, IDs and session context. A row that
// default decoding would refuse takes the default path, so its diagnostic and
// its effect on the session do not change.
//
// ProtocolStats counts an omitted row in Messages and MessageBytes, but in
// neither Decoded nor Deferred.
func WithPostgreSQLDataRows(enabled bool) CaptureOption {
	return func(c *CaptureConfig) error {
		if c.binParserConfig == nil {
			c.binParserConfig = &BinParserConfig{}
		}
		c.binParserConfig.DisablePostgreSQLDataRows = !enabled
		return nil
	}
}

// WithSessionPostgreSQLDataRows controls result row delivery for one session.
// It has the same default and framing behavior as WithPostgreSQLDataRows.
func WithSessionPostgreSQLDataRows(enabled bool) ProtocolSessionOption {
	return func(s *captureSession) error {
		s.f.a.config.DisablePostgreSQLDataRows = !enabled
		return nil
	}
}

// omitPostgresRow reports whether the framed message is a result row that
// decodes without an error. A row changes nothing in the session but its clock.
func (f *binFlow) omitPostgresRow(dir int, wire []byte, spec *binSpec) bool {
	if f.pg == nil || spec.entry != "PostgreSQLBackendFields" {
		return false
	}
	values, ok := stream_parser.PostgreSQLDataRowColumns(wire)
	if !ok {
		return false
	}
	s := &f.pg.state
	s.advance(f.directions[dir].ts)
	if s.lost || len(s.queue) == 0 {
		return true
	}
	cols, portal, _ := s.rowLayout(s.queue[0])
	return checkPostgresRow(values, cols, portal) == nil
}
