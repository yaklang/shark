package pcaputil

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type pgRowStep struct {
	dir  int
	wire []byte
	at   time.Duration
}

func pgRow(values ...string) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(values)))
	for _, v := range values {
		if v == "NULL" {
			b = append(b, 0xff, 0xff, 0xff, 0xff)
			continue
		}
		b = append(binary.BigEndian.AppendUint32(b, uint32(len(v))), v...)
	}
	return pgSessionMsg('D', b)
}

func pgRowBind(portal, statement string, formats ...uint16) []byte {
	b := fmt.Appendf(nil, "%s\x00%s\x00\x00\x00\x00\x00", portal, statement)
	b = binary.BigEndian.AppendUint16(b, uint16(len(formats)))
	for _, f := range formats {
		b = binary.BigEndian.AppendUint16(b, f)
	}
	return pgSessionMsg('B', b)
}

func pgRowExecute(portal string, limit uint32) []byte {
	return pgSessionMsg('E', binary.BigEndian.AppendUint32(append([]byte(portal), 0), limit))
}

func pgRowSteps(steps ...pgRowStep) []pgRowStep {
	return append([]pgRowStep{
		{0, pgSessionUntyped(196608, []byte("user\x00m2\x00\x00")), 0},
		{1, append(pgSessionMsg('R', []byte{0, 0, 0, 0}), pgSessionMsg('Z', []byte("I"))...), 0},
	}, steps...)
}

func pgRowMessages(messages ...[]byte) []byte { return bytes.Join(messages, nil) }

// pgRowReplay returns the events, the session state left before the close and
// the statistics.
func pgRowReplay(t testing.TB, steps []pgRowStep, chunk int, config BinParserConfig) ([]*ProtocolEvent, *binPostgres, ProtocolStats) {
	var events []*ProtocolEvent
	config.OnEvent = func(e *ProtocolEvent) { events = append(events, e) }
	c := NewDefaultConfig()
	require.NoError(t, WithBinParserConfig(config)(c))
	require.NoError(t, c.prepareBinParser())
	f := &binFlow{a: c.binParser, id: 1, endpoints: [2]string{"192.0.2.1:12345", "192.0.2.2:5432"}, ports: [2]uint16{12345, 5432}}
	for _, s := range steps {
		for w := s.wire; len(w) > 0; {
			n := len(w)
			if chunk > 0 {
				n = min(n, chunk)
			}
			f.feed(s.dir, w[:n], time.Unix(1, 0).Add(s.at))
			w = w[n:]
		}
	}
	pg := f.pg
	f.close(TrafficFlowCloseReason_FIN)
	require.Nil(t, f.a.err.Load())
	stats := f.a.stats()
	require.Zero(t, stats.BufferedBytes)
	return events, pg, stats
}

func isPostgresRow(e *ProtocolEvent) bool {
	return e.Error == "" && e.Entry == "PostgreSQLBackendFields" && len(e.Raw) > 0 && e.Raw[0] == 'D'
}

func TestPostgresDataRowsDisabled(t *testing.T) {
	query := pgSessionMsg('Q', []byte("SELECT a, b FROM t\x00"))
	columns := pgSessionMsg('T', pgSizeColumns(2))
	row, sync := pgRow("1", "NULL"), pgSessionMsg('S', nil)
	done := func(tag string) []byte { return pgSessionMsg('C', []byte(tag+"\x00")) }
	ready := func(status string) []byte { return pgSessionMsg('Z', []byte(status)) }
	failure := pgSessionMsg('E', []byte("SERROR\x00C22012\x00Mdivision by zero\x00\x00"))
	parse := func(name string) []byte { return pgSessionMsg('P', []byte(name+"\x00SELECT a, b FROM t\x00\x00\x00")) }
	describe := func(target string) []byte { return pgSessionMsg('D', []byte(target+"\x00")) }
	parsed, bound := pgSessionMsg('1', nil), pgSessionMsg('2', nil)
	next := []pgRowStep{{0, query, 0}, {1, pgRowMessages(columns, row, done("SELECT 1"), ready("I")), 0}}

	for _, tc := range []struct {
		name   string
		steps  []pgRowStep
		rows   int // omitted ones
		failed bool
		whole  bool // too large for tiny segments
	}{
		{name: "simple query", rows: 4, steps: pgRowSteps(pgRowStep{0, query, 0}, pgRowStep{1, pgRowMessages(columns, row, row, pgRow("", "xy"), done("SELECT 3"), ready("I")), 0}, next[0], next[1])},
		{name: "two results in one query", rows: 3, steps: pgRowSteps(pgRowStep{0, query, 0}, pgRowStep{1, pgRowMessages(columns, row, done("SELECT 1"), pgSessionMsg('T', pgSizeColumns(1)), pgRow("1"), pgRow("2"), done("SELECT 2"), ready("I")), 0})},
		{name: "row without columns", rows: 1, steps: pgRowSteps(pgRowStep{0, query, 0}, pgRowStep{1, pgRowMessages(pgSessionMsg('T', pgSizeColumns(0)), pgRow(), done("SELECT 1"), ready("I")), 0})},
		{name: "notice between rows", rows: 2, steps: pgRowSteps(pgRowStep{0, query, 0}, pgRowStep{1, pgRowMessages(columns, row, pgSessionMsg('N', []byte("SNOTICE\x00\x00")), row, done("SELECT 2"), ready("I")), 0})},
		{name: "pipelined", rows: 5, steps: pgRowSteps(
			pgRowStep{0, pgRowMessages(parse("s"), describe("Ss"), pgRowBind("", "s", 1), pgRowExecute("", 0), pgRowBind("p", "s", 0, 1), describe("Pp"), pgRowExecute("p", 0), sync, query), 0},
			pgRowStep{1, pgRowMessages(parsed, pgSessionMsg('t', []byte{0, 0}), columns, bound, row, row, done("SELECT 2"), bound, columns, row, done("SELECT 1"), ready("I"), columns, row, row, done("SELECT 2"), ready("I")), 0})},
		{name: "suspended portal", rows: 5, steps: pgRowSteps(
			pgRowStep{0, pgRowMessages(parse(""), pgRowBind("c", ""), describe("Pc"), pgRowExecute("c", 2), pgSessionMsg('H', nil)), 0},
			pgRowStep{1, pgRowMessages(parsed, bound, columns, row, row, pgSessionMsg('s', nil)), 0},
			pgRowStep{0, pgRowMessages(pgRowExecute("c", 2), pgRowExecute("c", 2), sync), 0},
			pgRowStep{1, pgRowMessages(row, row, pgSessionMsg('s', nil), row, done("SELECT 1"), ready("I")), 0})},
		{name: "error recovery", rows: 3, steps: pgRowSteps(
			pgRowStep{0, pgRowMessages(parse(""), pgRowBind("", ""), describe("P"), pgRowExecute("", 0), pgRowBind("", ""), pgRowExecute("", 0), sync), 0},
			pgRowStep{1, pgRowMessages(parsed, bound, columns, row, row, failure, ready("I")), 0}, next[0], next[1])},
		{name: "error in a simple query", rows: 2, steps: pgRowSteps(pgRowStep{0, query, 0}, pgRowStep{1, pgRowMessages(columns, row, failure, ready("I")), 0}, next[0], next[1])},
		{name: "copy", rows: 1, steps: pgRowSteps(
			pgRowStep{0, query, 0},
			pgRowStep{1, pgRowMessages(pgSessionMsg('H', []byte{0, 0, 1, 0, 0}), pgSessionMsg('d', []byte("1\n")), pgSessionMsg('d', []byte("2\n")), pgSessionMsg('c', nil), done("COPY 2"), ready("I")), 0},
			pgRowStep{0, query, 0}, pgRowStep{1, pgSessionMsg('G', []byte{0, 0, 1, 0, 0}), 0},
			pgRowStep{0, pgRowMessages(pgSessionMsg('d', []byte("3\n")), pgSessionMsg('c', nil)), 0}, pgRowStep{1, pgRowMessages(done("COPY 1"), ready("I")), 0}, next[0], next[1])},
		{name: "row without a query", rows: 2, steps: pgRowSteps(pgRowStep{1, row, 0}, next[0], next[1])},
		{name: "row outlives the context", rows: 4, steps: pgRowSteps(
			pgRowStep{0, query, 0}, pgRowStep{1, pgRowMessages(columns, row), time.Second}, pgRowStep{1, row, 32 * time.Second},
			pgRowStep{1, pgRowMessages(row, done("SELECT 3"), ready("I")), 32 * time.Second}, pgRowStep{0, query, 33 * time.Second}, pgRowStep{1, pgRowMessages(columns, row, done("SELECT 1"), ready("I")), 33 * time.Second})},
		{name: "column count mismatch", rows: 1, failed: true, steps: pgRowSteps(pgRowStep{0, query, 0}, pgRowStep{1, pgRowMessages(columns, row, pgRow("1"), row, done("SELECT 3"), ready("I")), 0})},
		{name: "format count mismatch", failed: true, steps: pgRowSteps(
			pgRowStep{0, pgRowMessages(parse(""), pgRowBind("", "", 0, 0, 1), describe("P"), pgRowExecute("", 0), sync), 0},
			pgRowStep{1, pgRowMessages(parsed, bound, columns, row, done("SELECT 1"), ready("I")), 0})},
		{name: "malformed row", rows: 1, failed: true, steps: pgRowSteps(pgRowStep{0, query, 0}, pgRowStep{1, pgRowMessages(columns, row, pgSessionMsg('D', []byte{0, 2, 0, 0, 0, 9, 'x'}), row, done("SELECT 3"), ready("I")), 0})},
		{name: "row over the decoder limit", rows: 1, failed: true, whole: true, steps: pgRowSteps(pgRowStep{0, query, 0}, pgRowStep{1, pgRowMessages(columns, row, pgRow("1", string(make([]byte, 1<<20))), row, done("SELECT 3"), ready("I")), 0})},
	} {
		for _, chunk := range []int{0, 1, 7} {
			if tc.whole && chunk != 0 {
				continue
			}
			for _, deferred := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/chunk=%d/deferred=%v", tc.name, chunk, deferred), func(t *testing.T) {
					all, wantState, wantStats := pgRowReplay(t, tc.steps, chunk, BinParserConfig{Deferred: deferred})
					got, state, stats := pgRowReplay(t, tc.steps, chunk, BinParserConfig{Deferred: deferred, DisablePostgreSQLDataRows: true})
					var want []*ProtocolEvent
					failed := false
					for _, e := range all {
						failed = failed || e.Error != ""
						if !isPostgresRow(e) {
							want = append(want, e)
						}
					}
					require.Equal(t, tc.failed, failed)
					require.Len(t, all, len(want)+tc.rows)
					require.Equal(t, want, got)
					require.Equal(t, wantState, state)
					if deferred {
						wantStats.Deferred -= uint64(tc.rows)
					} else {
						wantStats.Decoded -= uint64(tc.rows)
					}
					// Rows over several segments are not copied out of the
					// buffer, so only its peak may differ.
					require.LessOrEqual(t, stats.PeakBufferedBytes, wantStats.PeakBufferedBytes)
					stats.PeakBufferedBytes = wantStats.PeakBufferedBytes
					require.Equal(t, wantStats, stats)
				})
			}
		}
	}
}

func pgRowQuerySteps() []sessionStep {
	return []sessionStep{
		{0, pgSessionUntyped(196608, []byte("user\x00m2\x00\x00"))}, {1, pgSessionMsg('Z', []byte("I"))}, {0, pgSessionMsg('Q', []byte("SELECT 1\x00"))},
		{1, pgRowMessages(pgSessionMsg('T', pgSizeColumns(1)), pgRow("1"), pgSessionMsg('C', []byte("SELECT 1\x00")), pgSessionMsg('Z', []byte("I")))},
	}
}

func TestWithSessionPostgreSQLDataRows(t *testing.T) {
	for _, tc := range []struct {
		name    string
		options []ProtocolSessionOption
		rows    int
	}{
		{"default", nil, 1},
		{"disabled", []ProtocolSessionOption{WithSessionPostgreSQLDataRows(false)}, 0},
		{"re-enabled", []ProtocolSessionOption{WithSessionPostgreSQLDataRows(false), WithSessionPostgreSQLDataRows(true)}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := []ProtocolSessionOption{WithSessionTransport("tcp"), WithSessionPorts(12345, 5432)}
			s, err := NewProtocolSessionWithOptions(DefaultParserBudget(), append(opts, tc.options...)...)
			require.NoError(t, err)
			defer s.Close("done")
			rows, others := 0, 0
			for i, step := range pgRowQuerySteps() {
				out := s.Feed(step.dir, time.Unix(1, int64(i)), step.wire)
				require.Nil(t, out.Err)
				for _, e := range out.Events {
					require.Equal(t, "decoded", e.Status)
					if isPostgresRow(e) {
						rows++
					} else {
						others++
					}
				}
			}
			require.Equal(t, tc.rows, rows)
			require.Equal(t, 6, others)
		})
	}
}

func TestWithPostgreSQLDataRows(t *testing.T) {
	pcap := sessionTestPCAP(t, pgRowQuerySteps(), 5432, 0, false, false)
	for _, tc := range []struct {
		name    string
		options []CaptureOption
		rows    int
	}{
		{"default", nil, 1},
		{"enabled", []CaptureOption{WithPostgreSQLDataRows(false), WithPostgreSQLDataRows(true)}, 1},
		{"disabled", []CaptureOption{WithPostgreSQLDataRows(false)}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, others := 0, 0
			options := append(tc.options, WithOnProtocolMessage(func(e *ProtocolEvent) {
				require.Equal(t, "decoded", e.Status)
				if isPostgresRow(e) {
					rows++
				} else {
					others++
				}
			}))
			require.NoError(t, ReplayPcap(bytes.NewReader(pcap), options...))
			require.Equal(t, tc.rows, rows)
			require.Equal(t, 6, others)
		})
	}
}

func BenchmarkPostgresResultSet(b *testing.B) {
	values := make([]string, 10)
	for i := range values {
		values[i] = fmt.Sprintf("value %06d", i)
	}
	result := pgSessionMsg('T', pgSizeColumns(len(values)))
	for range 1000 {
		result = append(result, pgRow(values...)...)
	}
	result = append(append(result, pgSessionMsg('C', []byte("SELECT 1000\x00"))...), pgSessionMsg('Z', []byte("I"))...)
	query := pgSessionMsg('Q', []byte("SELECT * FROM t\x00"))
	for _, disabled := range []bool{false, true} {
		b.Run(fmt.Sprintf("rows=%v", !disabled), func(b *testing.B) {
			f := pgSizeFlow(b)
			f.a.config.Deferred, f.a.config.DisablePostgreSQLDataRows = false, disabled
			for _, s := range pgSizePrepare(0, 0) {
				f.feed(s.dir, s.wire, time.Unix(1, 0))
			}
			b.SetBytes(int64(len(result)))
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				f.feed(0, query, time.Unix(1, 0))
				for w := result; len(w) > 0; {
					n := min(len(w), 1448)
					f.feed(1, w[:n], time.Unix(1, 0))
					w = w[n:]
				}
			}
			if f.pg == nil || f.a.err.Load() != nil {
				b.Fatal("session lost")
			}
		})
	}
}
