package pcaputil

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func pgSizeFlow(t testing.TB) *binFlow {
	c := NewDefaultConfig()
	require.NoError(t, WithBinParserConfig(BinParserConfig{Deferred: true, OnEvent: func(*ProtocolEvent) {}})(c))
	require.NoError(t, c.prepareBinParser())
	return &binFlow{a: c.binParser, id: 1, endpoints: [2]string{"192.0.2.1:12345", "192.0.2.2:5432"}, ports: [2]uint16{12345, 5432}}
}

func pgSizeColumns(n int) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(n))
	for i := range n {
		b = append(b, fmt.Sprintf("column_%d\x00", i)...)
		b = append(b, make([]byte, 6)...)
		b = binary.BigEndian.AppendUint32(b, 23)
		b = binary.BigEndian.AppendUint16(b, 4)
		b = binary.BigEndian.AppendUint32(b, ^uint32(0))
		b = binary.BigEndian.AppendUint16(b, 1)
	}
	return b
}

// pgSizePrepare opens a session and prepares n statements of cols columns.
func pgSizePrepare(n, cols int) []sessionStep {
	steps := []sessionStep{{0, pgSessionUntyped(196608, []byte("user\x00m2\x00\x00"))}, {1, pgSessionMsg('R', []byte{0, 0, 0, 0})}, {1, pgSessionMsg('Z', []byte{'I'})}}
	for i := range n {
		name := fmt.Sprintf("stmt_%d\x00", i)
		steps = append(steps,
			sessionStep{0, pgSessionMsg('P', []byte(name+"SELECT 1\x00\x00\x00"))}, sessionStep{0, pgSessionMsg('D', []byte("S"+name))}, sessionStep{0, pgSessionMsg('S', nil)},
			sessionStep{1, pgSessionMsg('1', nil)}, sessionStep{1, pgSessionMsg('t', []byte{0, 0})}, sessionStep{1, pgSessionMsg('T', pgSizeColumns(cols))}, sessionStep{1, pgSessionMsg('Z', []byte{'T'})})
	}
	return steps
}

// pgSizeExecute runs prepared statement i once through the named portal.
func pgSizeExecute(i, cols int, portal string, status byte) []sessionStep {
	row := binary.BigEndian.AppendUint16(nil, uint16(cols))
	for range cols {
		row = append(row, 0, 0, 0, 4, 0, 0, 0, 42)
	}
	return []sessionStep{
		{0, pgSessionMsg('B', fmt.Appendf(nil, "%s\x00stmt_%d\x00\x00\x00\x00\x00\x00\x01\x00\x01", portal, i))}, {0, pgSessionMsg('D', []byte("P"+portal+"\x00"))}, {0, pgSessionMsg('E', []byte(portal+"\x00\x00\x00\x00\x00"))}, {0, pgSessionMsg('S', nil)},
		{1, pgSessionMsg('2', nil)}, {1, pgSessionMsg('T', pgSizeColumns(cols))}, {1, pgSessionMsg('D', row)}, {1, pgSessionMsg('C', []byte("SELECT 1\x00"))}, {1, pgSessionMsg('Z', []byte{status})},
	}
}

func TestPostgresStateSizeMatchesRecount(t *testing.T) {
	columns := func(c postgresColumns) int {
		if c.list == nil && c.size == 0 {
			return 0
		}
		return sessionSnapshotBytes(c.list)
	}
	recount := func(s *postgresState) int64 {
		n := int64(512 + len(s.queue)*128 + columns(s.columns))
		for _, q := range s.queue {
			n += int64(len(q.name) + len(q.statement) + 8*len(q.formats))
		}
		for k, v := range s.statements.byName {
			n += int64(96 + len(k) + columns(v.columns))
		}
		for k, v := range s.portals.byName {
			n += int64(96 + len(k) + len(v.statement) + 8*len(v.formats) + columns(v.columns))
		}
		return n
	}
	steps := pgSizePrepare(3, 4)
	steps = append(steps, pgSizeExecute(0, 4, "a", 'T')...)
	steps = append(steps, pgSizeExecute(1, 4, "a", 'T')...) // portal replaced
	steps = append(steps, pgSizeExecute(2, 4, "", 'T')...)
	peak := len(steps)
	steps = append(steps, pgSizePrepare(1, 9)[3:]...) // statement replaced
	for _, name := range []string{"Pa", "Pmissing", "Sstmt_1", "Smissing"} {
		steps = append(steps, sessionStep{0, pgSessionMsg('C', []byte(name+"\x00"))}, sessionStep{0, pgSessionMsg('S', nil)}, sessionStep{1, pgSessionMsg('3', nil)}, sessionStep{1, pgSessionMsg('Z', []byte{'T'})})
	}
	steps = append(steps, sessionStep{0, pgSessionMsg('Q', []byte("COMMIT\x00"))}, sessionStep{1, pgSessionMsg('C', []byte("COMMIT\x00"))}, sessionStep{1, pgSessionMsg('Z', []byte{'I'})})

	f := pgSizeFlow(t)
	for i, s := range steps {
		f.feed(s.dir, s.wire, time.Unix(1, 0))
		require.NotNil(t, f.pg, "step %d", i)
		require.Equal(t, recount(&f.pg.state), f.pg.state.storage(), "step %d", i)
		if i == peak-1 {
			require.Len(t, f.pg.state.statements.byName, 3)
			require.Len(t, f.pg.state.portals.byName, 2)
		}
	}
	require.Len(t, f.pg.state.statements.byName, 2)
	require.Len(t, f.pg.state.statements.byName["stmt_0"].columns.list, 9)
	require.Empty(t, f.pg.state.portals.byName)
	require.Zero(t, f.pg.state.portals.size)
	f.close(TrafficFlowCloseReason_FIN)
	require.Zero(t, f.a.stats().BufferedBytes)
	require.Nil(t, f.a.err.Load())
}

// Connection pools keep their prepared statements for hours. The cost of a
// message must not depend on how many there are.
func BenchmarkPostgresPreparedStatements(b *testing.B) {
	for _, n := range []int{1, 50, 400} {
		b.Run(fmt.Sprintf("statements=%d", n), func(b *testing.B) {
			f := pgSizeFlow(b)
			for _, s := range pgSizePrepare(n, 20) {
				f.feed(s.dir, s.wire, time.Unix(1, 0))
			}
			steps := pgSizeExecute(0, 20, "", 'I')
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				for _, s := range steps {
					f.feed(s.dir, s.wire, time.Unix(1, 0))
				}
			}
			if f.pg == nil || len(f.pg.state.statements.byName) != n || f.a.err.Load() != nil {
				b.Fatal("session lost")
			}
		})
	}
}
